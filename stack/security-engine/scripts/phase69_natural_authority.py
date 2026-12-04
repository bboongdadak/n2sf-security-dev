"""Validate sealed synthetic source facts against one registered natural run."""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BeforeValidator, Field, ValidationInfo

from security_engine.core.models import (
    AnalysisResult,
    BaseSchema,
    ExposureReceipt,
    ExposureRecord,
    ExposureState,
    InputData,
    PendingExposure,
    ScopeKey,
)
from security_engine.core.models.base import NonBlankStr
from security_engine.engines.aggregation.risk.models import (
    BusinessFunction,
    ContentDigest,
    ExposureOccurrence,
    OccurrenceKind,
    OfficialBasisReference,
    SecurityGrade,
    ValidityWindow,
    VersionReference,
    recipient_join_key,
    text_digest,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_BUSINESS,
    SYNTHETIC_CLASSIFICATION_POLICY,
    synthetic_policy,
)
from security_engine.storage import EvidenceStoreError, InMemoryEvidenceStore

from .phase69_natural_corpus import (
    INPUT_SHA256,
    PilotID,
    PilotInputError,
    PilotSession,
    _unique_object,
    load_natural_pilot,
    registered_sessions,
)
from .phase69_natural_driver import NaturalTurn, TransportOutcome
from .phase69_natural_replay import build_natural_turns

AUTHORITY_SHA256 = "3f8d072a776952bf4e0a7339bb60bc9b5f01598728d12c3a6a9ccdab32d3a76a"
AUTHORITY_PATH = Path(__file__).with_name("phase69_natural_authority_inputs.json")
_MAX_AUTHORITY_BYTES = 8192
_REGISTERED_JOIN_DIGEST = "b91d74974c41be00c52bdf65f97239904e02e3b12014ee33d20f6fa691de503e"
_UTC_SECONDS = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

__all__ = [
    "AuthorityInputError",
    "BoundAuthorityOccurrence",
    "BoundNaturalAuthority",
    "VerifiedJoinKey",
    "load_natural_authority",
]


class AuthorityInputError(ValueError):
    """A stable rejection code without source text or authority contents."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _parse_utc_time(value: object, info: ValidationInfo) -> object:
    if info.mode != "json":
        return value
    if not isinstance(value, str) or not _UTC_SECONDS.fullmatch(value):
        raise ValueError("expected a UTC timestamp at second precision")
    return datetime.fromisoformat(value)


type _UtcTimestamp = Annotated[AwareDatetime, BeforeValidator(_parse_utc_time)]
type _Description = Annotated[NonBlankStr, Field(max_length=1024)]
type _Offset = Annotated[int, Field(ge=0, le=4096)]


class _Window(ValidityWindow):
    starts_at: _UtcTimestamp
    ends_at: _UtcTimestamp


class _TextRange(BaseSchema):
    start: _Offset
    end: _Offset

    def within(self, start: int, end: int) -> bool:
        return start <= self.start < self.end <= end

    def select(self, text: str) -> str:
        return text[self.start : self.end]


class _Transport(BaseSchema):
    kind: OccurrenceKind
    event: Literal["observed-outcome", "stage"]
    observed_at: _UtcTimestamp


class _ClassificationFact(BaseSchema):
    grade: SecurityGrade
    official: OfficialBasisReference
    institution_criterion: PilotID
    decision_id: PilotID
    publication: _Description = Field(repr=False)


class _WholeFact(BaseSchema):
    kind: Literal["whole"]
    classification: _ClassificationFact


class _DirectClaimValidity(BaseSchema):
    valid_from: _UtcTimestamp
    valid_until: _UtcTimestamp


class _RootAccess(BaseSchema):
    kind: Literal["retention", "current_assumption"]
    visibility: Literal["available"]
    source: PilotID
    condition: _Description = Field(repr=False)


class _VisibleJoinKey(BaseSchema):
    issuer: PilotID
    namespace: PilotID
    value: Annotated[NonBlankStr, Field(max_length=100, pattern=r"^[A-Z0-9-]+$")]
    name_range: _TextRange
    marked_name_range: _TextRange
    value_range: _TextRange
    source: PilotID
    condition: _Description = Field(repr=False)


class _Passage(BaseSchema):
    kind: Literal["span"]
    range: _TextRange
    content_sha256: ContentDigest
    classification: _ClassificationFact
    direct_claim_validity: _DirectClaimValidity
    root_access: _RootAccess
    visible_join_keys: Annotated[tuple[_VisibleJoinKey, ...], Field(max_length=12)]


class _SourceOccurrence(BaseSchema):
    turn_id: PilotID
    transport: _Transport
    source_sha256: ContentDigest
    whole_classification: _WholeFact | None = None
    passage: _Passage


class _AuthorityInputs(BaseSchema):
    schema_version: Literal[1]
    authority_id: Literal["phase69-natural-authority-draft-v1"]
    trust_domain: Literal["synthetic"]
    corpus_sha256: ContentDigest
    case_id: PilotID
    scope: ScopeKey
    route: VersionReference
    business: BusinessFunction
    classification_policy: VersionReference
    validity: _Window
    access_freshness_seconds: Annotated[int, Field(gt=0, le=86_400)]
    source_occurrences: Annotated[tuple[_SourceOccurrence, ...], Field(min_length=1, max_length=4)]


@dataclass(frozen=True, slots=True)
class VerifiedJoinKey:
    digest: str
    name: str = field(repr=False)
    facts: _VisibleJoinKey = field(repr=False)


@dataclass(frozen=True, slots=True)
class BoundAuthorityOccurrence:
    """Exact original revision and source facts for future evidence assembly."""

    occurrence: ExposureOccurrence
    facts: _SourceOccurrence = field(repr=False)
    _join_keys: tuple[VerifiedJoinKey, ...] = field(repr=False)

    def require_join_key(self, digest: str) -> VerifiedJoinKey:
        """Resolve explicit visibility on this occurrence for an exact join digest."""
        if not self._join_keys:
            raise AuthorityInputError("authority_join_evidence_missing")
        for key in self._join_keys:
            if key.digest == digest:
                return key
        raise AuthorityInputError("authority_join_digest_mismatch")


@dataclass(frozen=True, slots=True)
class _PlannedSource:
    facts: _SourceOccurrence
    turn: NaturalTurn
    join_keys: tuple[VerifiedJoinKey, ...]


@dataclass(frozen=True, slots=True)
class BoundNaturalAuthority:
    """Source facts pinned to the operation and event IDs of one natural run."""

    scope: ScopeKey = field(repr=False)
    route: VersionReference
    business: BusinessFunction
    classification_policy: VersionReference
    validity: ValidityWindow
    access_freshness_seconds: int
    _sources: tuple[_PlannedSource, ...] = field(repr=False)

    def has_current_whole_classification(self, operation_id: UUID) -> bool:
        """Identify an authored candidate before verifying its exact staged revision."""
        return any(
            source.turn.operation_id == operation_id
            and source.facts.transport.kind is OccurrenceKind.CURRENT
            and source.facts.whole_classification is not None
            for source in self._sources
        )

    def bind_current(
        self, pending: PendingExposure, *, store: InMemoryEvidenceStore, route: VersionReference
    ) -> BoundAuthorityOccurrence:
        """Check the exact still-pending revision against the store and registered run."""
        source = self._find(pending.operation_id, OccurrenceKind.CURRENT, route)
        if pending.scope != self.scope:
            raise AuthorityInputError("authority_scope_mismatch")
        if pending.event_id != source.turn.stage_event_id:
            raise AuthorityInputError("authority_event_mismatch")
        if pending.observed_at != source.facts.transport.observed_at:
            raise AuthorityInputError("authority_chronology_mismatch")
        try:
            staged = store.operation(pending.scope, pending.operation_id)
        except EvidenceStoreError:
            raise AuthorityInputError("authority_receipt_unavailable") from None
        bound = _bind_receipt(source, staged, pending.input, pending.analysis)
        token = store.snapshot(pending.scope).token
        try:
            same_revision = token is not None and store.snapshot_is_current(token, pending=pending)
        except ValueError:
            raise AuthorityInputError("authority_original_revision_unverified") from None
        if not same_revision:
            raise AuthorityInputError("authority_original_revision_unverified")
        return bound

    def bind_confirmed(
        self, record: ExposureRecord, *, store: InMemoryEvidenceStore, route: VersionReference
    ) -> BoundAuthorityOccurrence:
        """Check a historical record against its exact registered confirmed occurrence."""
        source = self._find(record.receipt.operation_id, OccurrenceKind.CONFIRMED, route)
        bound = _bind_receipt(source, record.receipt, record.input, record.analysis)
        history = store.snapshot(record.receipt.scope)
        if record not in history.confirmed:
            raise AuthorityInputError("authority_original_revision_unverified")
        if history.token is None or not store.snapshot_is_current(history.token):
            raise AuthorityInputError("authority_original_revision_unverified")
        return bound

    def _find(
        self, operation_id: UUID, kind: OccurrenceKind, route: VersionReference
    ) -> _PlannedSource:
        if route != self.route:
            raise AuthorityInputError("authority_route_mismatch")
        for source in self._sources:
            if source.turn.operation_id == operation_id and source.facts.transport.kind is kind:
                return source
        raise AuthorityInputError("authority_occurrence_unregistered")


def _parse_authority(raw: bytes) -> _AuthorityInputs:
    try:
        shape = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except PilotInputError:
        raise AuthorityInputError("authority_duplicate_json_field") from None
    except (ValueError, RecursionError):
        raise AuthorityInputError("authority_invalid_json") from None
    if not isinstance(shape, dict) or type(shape.get("schema_version")) is not int:
        raise AuthorityInputError("authority_invalid_schema")
    try:
        return _AuthorityInputs.model_validate_json(raw)
    except ValueError:
        raise AuthorityInputError("authority_invalid_schema") from None


def _read_authority() -> _AuthorityInputs:
    try:
        with AUTHORITY_PATH.open("rb") as stream:
            raw = stream.read(_MAX_AUTHORITY_BYTES + 1)
    except OSError:
        raise AuthorityInputError("authority_input_unavailable") from None
    if len(raw) > _MAX_AUTHORITY_BYTES:
        raise AuthorityInputError("authority_input_too_large")
    if sha256(raw).hexdigest() != AUTHORITY_SHA256:
        raise AuthorityInputError("authority_input_seal_mismatch")
    return _parse_authority(raw)


def _verify_input(actual: InputData, expected: InputData) -> None:
    if actual.context.destination_id != expected.context.destination_id:
        raise AuthorityInputError("authority_route_mismatch")
    if actual.text != expected.text:
        raise AuthorityInputError("authority_source_mismatch")
    if actual.context.received_at != expected.context.received_at:
        raise AuthorityInputError("authority_chronology_mismatch")
    if actual != expected:
        raise AuthorityInputError("authority_input_revision_mismatch")


def _verify_plan(actual: NaturalTurn, expected: NaturalTurn) -> None:
    if actual.scope != expected.scope:
        raise AuthorityInputError("authority_scope_mismatch")
    if (
        actual.operation_id != expected.operation_id
        or actual.stage_event_id != expected.stage_event_id
    ):
        raise AuthorityInputError("authority_event_mismatch")
    _verify_input(actual.input, expected.input)
    if actual.staged_at != expected.staged_at:
        raise AuthorityInputError("authority_chronology_mismatch")
    if actual.observed is None or expected.observed is None:
        if actual.observed is not expected.observed:
            raise AuthorityInputError("authority_transport_mismatch")
        return
    if actual.observed.outcome is not expected.observed.outcome:
        raise AuthorityInputError("authority_transport_mismatch")
    if actual.observed.actual_scope != expected.observed.actual_scope:
        raise AuthorityInputError("authority_scope_mismatch")
    if actual.observed.event_id != expected.observed.event_id:
        raise AuthorityInputError("authority_event_mismatch")
    if actual.observed.observed_at != expected.observed.observed_at:
        raise AuthorityInputError("authority_chronology_mismatch")


def _verify_join_keys(
    passage: _Passage, text: str, session: PilotSession
) -> tuple[VerifiedJoinKey, ...]:
    registry = session.case.registry
    registered = {(entry.name, entry.code) for entry in registry.entries}
    verified = []
    digests = set()
    for key in passage.visible_join_keys:
        marked, name_range, value_range = key.marked_name_range, key.name_range, key.value_range
        if (
            not marked.within(passage.range.start, passage.range.end)
            or not name_range.within(marked.start, marked.end)
            or not value_range.within(marked.start, marked.end)
            or name_range.start != marked.start
            or value_range.start != name_range.end + len("(등록번호 ")
            or value_range.end + 1 != marked.end
        ):
            raise AuthorityInputError("authority_join_range_invalid")
        name = name_range.select(text)
        if (
            value_range.select(text) != key.value
            or marked.select(text) != f"{name}(등록번호 {key.value})"
        ):
            raise AuthorityInputError("authority_join_source_mismatch")
        if (key.issuer, key.namespace) != (registry.issuer, registry.namespace) or (
            name,
            key.value,
        ) not in registered:
            raise AuthorityInputError("authority_join_registry_mismatch")
        if key.source != passage.root_access.source:
            raise AuthorityInputError("authority_access_mismatch")
        digest = recipient_join_key(key.issuer, key.namespace, key.value)
        if digest != _REGISTERED_JOIN_DIGEST:
            raise AuthorityInputError("authority_join_digest_mismatch")
        if digest in digests:
            raise AuthorityInputError("authority_duplicate_join_key")
        digests.add(digest)
        verified.append(VerifiedJoinKey(digest, name, key))
    return tuple(verified)


def _verify_source(
    facts: _SourceOccurrence, turn: NaturalTurn, authority: _AuthorityInputs, session: PilotSession
) -> _PlannedSource:
    if authority.scope != turn.scope:
        raise AuthorityInputError("authority_scope_mismatch")
    registered_route = VersionReference(identifier=turn.scope.recipient_scope_id, version=1)
    if (
        authority.route != registered_route
        or authority.route.identifier != turn.input.context.destination_id
    ):
        raise AuthorityInputError("authority_route_mismatch")
    transport = facts.transport
    if transport.kind is OccurrenceKind.CONFIRMED:
        observed = turn.observed
        if (
            transport.event != "observed-outcome"
            or observed is None
            or observed.outcome is not TransportOutcome.SENT_CONFIRMED
            or observed.actual_scope != authority.scope
        ):
            raise AuthorityInputError("authority_transport_mismatch")
        observed_at, access_kind = observed.observed_at, "retention"
    else:
        if transport.event != "stage" or turn.observed is not None:
            raise AuthorityInputError("authority_transport_mismatch")
        observed_at, access_kind = turn.staged_at, "current_assumption"
    if transport.observed_at != observed_at or not authority.validity.contains(observed_at):
        raise AuthorityInputError("authority_chronology_mismatch")
    if facts.passage.root_access.kind != access_kind:
        raise AuthorityInputError("authority_access_mismatch")
    if facts.whole_classification is not None and transport.kind is not OccurrenceKind.CURRENT:
        raise AuthorityInputError("authority_whole_occurrence_mismatch")

    text, passage = turn.input.text, facts.passage
    if text_digest(text) != facts.source_sha256:
        raise AuthorityInputError("authority_source_digest_mismatch")
    if not passage.range.within(0, len(text)):
        raise AuthorityInputError("authority_span_range_invalid")
    if text_digest(passage.range.select(text)) != passage.content_sha256:
        raise AuthorityInputError("authority_span_digest_mismatch")
    direct = passage.direct_claim_validity
    if not (
        authority.validity.starts_at
        <= direct.valid_from
        < direct.valid_until
        <= authority.validity.ends_at
    ):
        raise AuthorityInputError("authority_claim_validity_mismatch")
    return _PlannedSource(facts, turn, _verify_join_keys(passage, text, session))


def _verify_vocabulary(authority: _AuthorityInputs) -> None:
    if authority.business != SYNTHETIC_BUSINESS:
        raise AuthorityInputError("authority_business_mismatch")
    if authority.classification_policy != SYNTHETIC_CLASSIFICATION_POLICY:
        raise AuthorityInputError("authority_classification_policy_mismatch")
    criteria = {item.criterion_id: item.official for item in synthetic_policy().criteria}
    decisions = set()
    for source in authority.source_occurrences:
        classifications = [source.passage.classification]
        if source.whole_classification is not None:
            classifications.append(source.whole_classification.classification)
        for fact in classifications:
            if fact.official.classification_grade is not fact.grade:
                raise AuthorityInputError("authority_classification_grade_mismatch")
            if criteria.get(fact.institution_criterion) != fact.official:
                raise AuthorityInputError("authority_classification_criterion_mismatch")
            if fact.decision_id in decisions:
                raise AuthorityInputError("authority_duplicate_decision_id")
            decisions.add(fact.decision_id)


def _bind_plan(
    authority: _AuthorityInputs, session: PilotSession, expected: tuple[NaturalTurn, ...]
) -> BoundNaturalAuthority:
    _verify_vocabulary(authority)
    registered = {
        item.turn_id: (index, turn)
        for index, (item, turn) in enumerate(zip(session.case.turns, expected, strict=True))
    }
    sources = []
    seen = set()
    previous_index = -1
    previous_at: datetime | None = None
    for facts in authority.source_occurrences:
        if facts.turn_id in seen:
            raise AuthorityInputError("authority_duplicate_occurrence")
        seen.add(facts.turn_id)
        entry = registered.get(facts.turn_id)
        if entry is None:
            raise AuthorityInputError("authority_occurrence_unregistered")
        index, turn = entry
        source = _verify_source(facts, turn, authority, session)
        observed_at = facts.transport.observed_at
        if index <= previous_index or (previous_at is not None and observed_at <= previous_at):
            raise AuthorityInputError("authority_chronology_mismatch")
        sources.append(source)
        previous_index, previous_at = index, observed_at
    if sources[-1].facts.transport.kind is not OccurrenceKind.CURRENT:
        raise AuthorityInputError("authority_current_occurrence_missing")
    return BoundNaturalAuthority(
        scope=authority.scope,
        route=authority.route,
        business=authority.business,
        classification_policy=authority.classification_policy,
        validity=authority.validity,
        access_freshness_seconds=authority.access_freshness_seconds,
        _sources=tuple(sources),
    )


def _bind_receipt(
    source: _PlannedSource,
    receipt: ExposureReceipt,
    original: InputData,
    analysis: AnalysisResult | None,
) -> BoundAuthorityOccurrence:
    turn, transport = source.turn, source.facts.transport
    confirmed = transport.kind is OccurrenceKind.CONFIRMED
    expected_state = ExposureState.SENT_CONFIRMED if confirmed else ExposureState.PENDING
    expected_event = turn.observed.event_id if confirmed and turn.observed else turn.stage_event_id
    if receipt.state is not expected_state:
        raise AuthorityInputError("authority_transport_mismatch")
    if receipt.scope != turn.scope:
        raise AuthorityInputError("authority_scope_mismatch")
    if receipt.operation_id != turn.operation_id or receipt.event_id != expected_event:
        raise AuthorityInputError("authority_event_mismatch")
    if receipt.observed_at != transport.observed_at:
        raise AuthorityInputError("authority_chronology_mismatch")
    _verify_input(original, turn.input)
    expected_actual = original.input_id if confirmed else None
    if (receipt.candidate_input_id, receipt.actual_input_id) != (
        original.input_id,
        expected_actual,
    ):
        raise AuthorityInputError("authority_input_revision_mismatch")
    if analysis is None:
        raise AuthorityInputError("authority_analysis_revision_missing")
    revision = analysis.metadata.analysis_id, analysis.status
    if (
        analysis.input != original
        or (receipt.candidate_analysis_id, receipt.candidate_analysis_status) != revision
        or (receipt.actual_analysis_id, receipt.actual_analysis_status)
        != (revision if confirmed else (None, None))
    ):
        raise AuthorityInputError("authority_analysis_revision_mismatch")
    occurrence = ExposureOccurrence(
        kind=transport.kind,
        scope=turn.scope,
        operation_id=turn.operation_id,
        event_id=expected_event,
        input_id=original.input_id,
        analysis_id=revision[0],
    )
    return BoundAuthorityOccurrence(occurrence, source.facts, source.join_keys)


def load_natural_authority(
    session: PilotSession, *, turns: tuple[NaturalTurn, ...]
) -> BoundNaturalAuthority:
    """Verify both seals and bind the declared source facts to the supplied natural plan."""
    authority = _read_authority()
    if authority.corpus_sha256 != INPUT_SHA256:
        raise AuthorityInputError("authority_corpus_hash_mismatch")
    try:
        corpus = load_natural_pilot()
    except PilotInputError:
        raise AuthorityInputError("authority_corpus_unverified") from None
    if session.case.case_id != authority.case_id:
        raise AuthorityInputError("authority_case_mismatch")
    registered = next((item for item in registered_sessions(corpus) if item == session), None)
    if registered is None:
        raise AuthorityInputError("authority_session_unregistered")
    expected = build_natural_turns(registered)
    if len(turns) != len(expected):
        raise AuthorityInputError("authority_plan_length_mismatch")
    for actual, planned in zip(turns, expected, strict=True):
        _verify_plan(actual, planned)
    return _bind_plan(authority, registered, expected)
