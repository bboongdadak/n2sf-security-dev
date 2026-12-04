"""Attach sealed direct validity to uniquely grounded Phase 6.9 claims."""

from collections import Counter
from dataclasses import dataclass, field
from enum import StrEnum

from security_engine.core.models import (
    AnalysisResult,
    EntityEvidenceKind,
    EvidenceSnapshot,
    ExposureReceipt,
    PendingExposure,
    SnapshotToken,
    SourceSpan,
)
from security_engine.engines.aggregation import (
    ClaimValidity,
    GraphClaim,
    GraphSource,
    KnowledgeGraphRetriever,
)
from security_engine.engines.aggregation.risk.models import OccurrenceKind
from security_engine.storage import EvidenceStoreError, InMemoryEvidenceStore

from .phase69_natural_authority import (
    AuthorityInputError,
    BoundAuthorityOccurrence,
    BoundNaturalAuthority,
)


class ValidityGap(StrEnum):
    AUTHORITY_MISSING = "authority_missing"
    INPUT_UNVERIFIED = "input_unverified"
    SCOPE_MISMATCH = "scope_mismatch"
    ROUTE_MISMATCH = "route_mismatch"
    SNAPSHOT_UNVERIFIED = "snapshot_unverified"
    PENDING_UNVERIFIED = "pending_unverified"
    OCCURRENCE_UNREGISTERED = "occurrence_unregistered"
    OCCURRENCE_UNVERIFIED = "occurrence_unverified"
    ANALYSIS_MISSING = "analysis_missing"
    GRAPH_UNAVAILABLE = "graph_unavailable"
    CLAIM_UNMATCHED = "claim_unmatched"
    CLAIM_AMBIGUOUS = "claim_ambiguous"


@dataclass(frozen=True, slots=True)
class ClaimValidityBridgeResult:
    annotations: tuple[ClaimValidity, ...] = field(default=(), repr=False)
    gaps: tuple[tuple[ValidityGap, int], ...] = ()


def _unavailable(reason: ValidityGap) -> ClaimValidityBridgeResult:
    return ClaimValidityBridgeResult(gaps=((reason, 1),))


def _target_validity(
    bound: BoundAuthorityOccurrence,
    receipt: ExposureReceipt,
    analysis: AnalysisResult,
    claims: tuple[GraphClaim, ...],
) -> ClaimValidity | ValidityGap:
    occurrence = bound.occurrence
    confirmed = occurrence.kind is OccurrenceKind.CONFIRMED
    expected = GraphSource(
        scope=occurrence.scope,
        operation_id=occurrence.operation_id,
        event_id=occurrence.event_id,
        input_id=occurrence.input_id,
        analysis_id=occurrence.analysis_id,
        kind=EntityEvidenceKind.CONFIRMED if confirmed else EntityEvidenceKind.PENDING,
        observed_at=receipt.observed_at,
        sequence=receipt.sequence if confirmed else None,
        analysis_status=analysis.status,
        analysis_issues=analysis.issues,
    )
    passage = bound.facts.passage
    source_span = SourceSpan(
        input_id=occurrence.input_id, start=passage.range.start, end=passage.range.end
    )
    target = None
    for claim in claims:
        if claim.source != expected or not claim.eligible:
            continue
        if not any(
            span.input_id == source_span.input_id
            and span.start <= source_span.start < source_span.end <= span.end
            for span in claim.statement.source_spans
        ):
            continue
        if target is not None:
            return ValidityGap.CLAIM_AMBIGUOUS
        target = claim
    if target is None:
        return ValidityGap.CLAIM_UNMATCHED
    return ClaimValidity(
        source=target.source,
        statement_id=target.statement.statement_id,
        source_span=source_span,
        valid_from=passage.direct_claim_validity.valid_from,
        valid_until=passage.direct_claim_validity.valid_until,
    )


def build_claim_validity(
    authority: BoundNaturalAuthority | None = None,
    *,
    store: InMemoryEvidenceStore,
    pending: PendingExposure,
    history: EvidenceSnapshot,
) -> ClaimValidityBridgeResult:
    """Use a loader-verified authority and the exact before-outcome store snapshot."""
    if authority is None:
        return _unavailable(ValidityGap.AUTHORITY_MISSING)
    if (
        type(authority) is not BoundNaturalAuthority
        or type(store) is not InMemoryEvidenceStore
        or type(pending) is not PendingExposure
        or type(history) is not EvidenceSnapshot
        or (history.token is not None and type(history.token) is not SnapshotToken)
    ):
        return _unavailable(ValidityGap.INPUT_UNVERIFIED)
    try:
        pending = PendingExposure.model_validate(pending)
    except ValueError:
        return _unavailable(ValidityGap.PENDING_UNVERIFIED)
    live = store.snapshot(pending.scope)
    token = live.token
    if authority.scope != pending.scope or (
        history.token is not None and history.token.scope != pending.scope
    ):
        return _unavailable(ValidityGap.SCOPE_MISMATCH)
    if authority.route.identifier != pending.input.context.destination_id:
        return _unavailable(ValidityGap.ROUTE_MISMATCH)
    if token is None or history != live:
        return _unavailable(ValidityGap.SNAPSHOT_UNVERIFIED)
    if not store.snapshot_is_current(token, pending=pending):
        return _unavailable(ValidityGap.PENDING_UNVERIFIED)
    try:
        staged = store.operation(pending.scope, pending.operation_id)
    except EvidenceStoreError:
        return _unavailable(ValidityGap.PENDING_UNVERIFIED)
    prior = (*(record.receipt for record in live.confirmed), *live.delivery_unknown)
    if any(
        receipt.sequence >= staged.sequence or receipt.observed_at > staged.observed_at
        for receipt in prior
    ):
        return _unavailable(ValidityGap.SNAPSHOT_UNVERIFIED)

    gaps: Counter[ValidityGap] = Counter()
    bindings: list[tuple[BoundAuthorityOccurrence, ExposureReceipt, AnalysisResult]] = []
    for record in live.confirmed:
        try:
            bound = authority.bind_confirmed(record, store=store, route=authority.route)
        except AuthorityInputError as error:
            gaps[_binding_gap(error)] += 1
        else:
            assert record.analysis is not None
            bindings.append((bound, record.receipt, record.analysis))
    try:
        bound = authority.bind_current(pending, store=store, route=authority.route)
    except AuthorityInputError as error:
        gaps[_binding_gap(error)] += 1
    else:
        assert pending.analysis is not None
        bindings.append((bound, staged, pending.analysis))

    annotations = []
    if bindings:
        graph = KnowledgeGraphRetriever(store).build(pending.scope, current=pending)
        if graph.token != token or graph.combined is None or graph.issues:
            gaps[ValidityGap.GRAPH_UNAVAILABLE] += len(bindings)
        else:
            for bound, receipt, analysis in bindings:
                result = _target_validity(bound, receipt, analysis, graph.combined.claims)
                if isinstance(result, ClaimValidity):
                    annotations.append(result)
                else:
                    gaps[result] += 1
    if not store.snapshot_is_current(token, pending=pending):
        return _unavailable(ValidityGap.SNAPSHOT_UNVERIFIED)
    return ClaimValidityBridgeResult(tuple(annotations), tuple(sorted(gaps.items())))


def _binding_gap(error: AuthorityInputError) -> ValidityGap:
    match error.code:
        case "authority_occurrence_unregistered":
            return ValidityGap.OCCURRENCE_UNREGISTERED
        case "authority_analysis_revision_missing":
            return ValidityGap.ANALYSIS_MISSING
        case _:
            return ValidityGap.OCCURRENCE_UNVERIFIED
