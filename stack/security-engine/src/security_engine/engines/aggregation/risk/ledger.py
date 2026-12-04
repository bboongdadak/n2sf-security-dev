from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
from queue import Empty, SimpleQueue
from threading import RLock
from typing import Protocol, Self
from uuid import UUID, uuid4
from weakref import ReferenceType, ref

from pydantic import Field, ValidationError

from security_engine.core.models.analysis import AnalysisResult
from security_engine.core.models.base import BaseSchema
from security_engine.core.models.context import InputData, SourceSpan
from security_engine.core.models.enums import StatementOrigin
from security_engine.core.models.evidence import (
    EvidenceSnapshot,
    ExposureState,
    PendingExposure,
    ScopeKey,
)
from security_engine.storage.evidence import InMemoryEvidenceStore

from .._inference_models import RuleRegistry
from ..rule_inference import DEFAULT_INFERENCE_REGISTRY
from .models import (
    AccessKind,
    AccessStatus,
    AccessVisibility,
    AssessmentBinding,
    AssetReference,
    AuthorityGrant,
    AuthorityRole,
    BusinessFunction,
    ClassificationCheck,
    ClassificationEvidence,
    ClassificationEvidenceStatus,
    ExposureOccurrence,
    ExtentBinding,
    ExtentKind,
    ImpactComparison,
    ImpactContext,
    ImpactEvidence,
    ImpactStandard,
    InformationExtent,
    InstitutionPolicySnapshot,
    Issuance,
    LedgerReference,
    OccurrenceKind,
    PolicyLimits,
    PolicyScope,
    RecipientAccessEvidence,
    RecipientBoundary,
    RiskAssessmentResult,
    TargetCriterionEvidence,
    TargetCriterionPurpose,
    TrustDomain,
    ValidityWindow,
    VersionReference,
    text_digest,
)

Status = ClassificationEvidenceStatus


class EvidenceVerificationError(ValueError):
    """A trusted policy or exact evidence could not be established."""


class EvidenceBudgetError(EvidenceVerificationError):
    """Bounded lookup was stopped before it could establish authoritative evidence."""

    diagnostic_snapshot: VerificationSnapshot | None = None


class PolicyUnavailableError(EvidenceVerificationError):
    """A trusted attempt is known, but an approved policy cannot be pinned."""

    def __init__(self, binding: AssessmentBinding, observed_at: datetime) -> None:
        super().__init__("approved applicable policy is unavailable")
        self.binding = binding
        self.observed_at = observed_at


class IssuerCredential:
    """Opaque grant handle. A standalone or copied handle has no authority."""

    __slots__ = ()


class RouteMapping(BaseSchema):
    business: BusinessFunction
    boundary: RecipientBoundary
    validity: ValidityWindow

    @property
    def scope(self) -> PolicyScope:
        return self.boundary.policy_scope(self.business)


class ExtentAttestation(BaseSchema):
    scope: PolicyScope
    binding: ExtentBinding
    validity: ValidityWindow


class AuxiliaryAssetAttestation(BaseSchema):
    scope: PolicyScope = Field(repr=False)
    asset: AssetReference = Field(repr=False)
    validity: ValidityWindow


class PolicyApproval(BaseSchema):
    scope: PolicyScope
    publication: LedgerReference
    validity: ValidityWindow


type EvidenceValue = (
    InstitutionPolicySnapshot
    | PolicyApproval
    | RouteMapping
    | ExtentAttestation
    | AuxiliaryAssetAttestation
    | ClassificationEvidence
    | RecipientAccessEvidence
    | ImpactEvidence
    | TargetCriterionEvidence
)


class LedgerRecord(BaseSchema):
    issuance: Issuance
    value: EvidenceValue = Field(repr=False)


class EvidenceLookup(Protocol):
    """Authenticated, domain-bound evidence lookup supplied by trusted assembly."""

    def lookup(self, reference: LedgerReference) -> LedgerRecord | None: ...


class OperationalEvidenceLookup(Protocol):
    """Port for a future authenticated operational ledger client."""

    def lookup_operational(self, reference: LedgerReference) -> LedgerRecord | None: ...


class TrustedIssuer(Protocol):
    def issue(self, credential: IssuerCredential, value: EvidenceValue) -> LedgerRecord: ...


class OperationalEvidenceBoundary:
    """Only consult the injected operational authority for operational references."""

    def __init__(self, lookup: OperationalEvidenceLookup) -> None:
        self._lookup = lookup

    def lookup(self, reference: LedgerReference) -> LedgerRecord | None:
        reference = LedgerReference.model_validate(reference)
        if reference.domain is not TrustDomain.OPERATIONAL:
            return None
        record = self._lookup.lookup_operational(reference)
        if record is None:
            return None
        try:
            record = LedgerRecord.model_validate(record)
        except ValidationError:
            return None
        if record.issuance.reference != reference or not _record_is_bound(record):
            return None
        return record


class VerificationSnapshot(BaseSchema):
    binding: AssessmentBinding
    policy: LedgerRecord
    approval: LedgerReference
    route: LedgerReference
    generation: int
    verified_at: datetime
    expires_at: datetime


class AccessCheck(BaseSchema):
    business: BusinessFunction = Field(repr=False)
    boundary: RecipientBoundary = Field(repr=False)
    extent: InformationExtent = Field(repr=False)
    occurrence: ExposureOccurrence | None = Field(repr=False)
    status: AccessStatus
    visible_evidence: tuple[LedgerReference, ...] = ()
    exclusion_evidence: tuple[LedgerReference, ...] = ()


class VerifiedImpactComparison(BaseSchema):
    comparison: ImpactComparison
    before: tuple[ImpactEvidence, ...]
    after: tuple[ImpactEvidence, ...]


@dataclass(frozen=True, slots=True)
class AssessmentEvidence:
    """Bounded read of evidence applicable to one pinned evaluation instant."""

    records: tuple[LedgerRecord, ...]
    extent_attestations: tuple[LedgerRecord, ...]
    classifications: tuple[tuple[LedgerRecord, ClassificationEvidenceStatus], ...]
    windows: dict[LedgerReference, ValidityWindow]


@dataclass(frozen=True)
class _Pinned:
    pending: PendingExposure
    history: EvidenceSnapshot


@dataclass(frozen=True)
class _IssuedObject:
    value: ReferenceType[BaseSchema]
    digest: str
    pending: _Pinned | None = None
    snapshot: VerificationSnapshot | None = None


def _digest(domain: str, *values: object) -> str:
    payload = [
        value.model_dump(mode="json", warnings="error") if isinstance(value, BaseSchema) else value
        for value in values
    ]
    encoded = json.dumps(
        payload, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    )
    return sha256(f"{domain}\0{encoded}".encode()).hexdigest()


def _record_digest(
    ledger_id: UUID,
    record_id: UUID,
    domain: TrustDomain,
    grant_id: UUID,
    issuer: str,
    issued_at: datetime,
    value: EvidenceValue,
) -> str:
    return _digest(
        f"n2sf-risk/v1/{domain}/{type(value).__name__}",
        str(ledger_id),
        str(record_id),
        str(grant_id),
        issuer,
        issued_at.isoformat(),
        value,
    )


def _record_is_bound(record: LedgerRecord) -> bool:
    issued = record.issuance
    reference = issued.reference
    return compare_digest(
        reference.digest,
        _record_digest(
            reference.ledger_id,
            reference.record_id,
            reference.domain,
            issued.grant_id,
            issued.issuer_id,
            issued.issued_at,
            record.value,
        ),
    )


def selected_content_digest(source: InputData, spans: tuple[SourceSpan, ...]) -> str:
    """Bind multiple selected ranges with explicit boundaries and their exact characters."""
    if len(spans) == 1:
        span = spans[0]
        return text_digest(source.text[span.start : span.end])
    return _digest(
        "n2sf-risk/v1/selected-spans",
        [[span.start, span.end, source.text[span.start : span.end]] for span in spans],
    )


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _deadline(start: datetime, seconds: int) -> datetime:
    try:
        return start + timedelta(seconds=seconds)
    except OverflowError:
        return datetime.max.replace(tzinfo=UTC)


def _value_scope(value: EvidenceValue) -> PolicyScope:
    if isinstance(value, RecipientAccessEvidence):
        return value.boundary.policy_scope(value.business)
    if isinstance(value, ImpactEvidence):
        return value.context.boundary.policy_scope(value.context.business)
    return value.scope


def _value_asset(value: EvidenceValue) -> AssetReference | None:
    if isinstance(value, ClassificationEvidence | RecipientAccessEvidence):
        return value.extent.asset
    if isinstance(value, ExtentAttestation):
        return value.binding.extent.asset
    if isinstance(value, AuxiliaryAssetAttestation):
        return value.asset
    if isinstance(value, ImpactEvidence) and value.individual is not None:
        return value.individual.extent.asset
    if isinstance(value, TargetCriterionEvidence) and value.target.linked_extent is not None:
        return value.target.linked_extent.extent.asset
    return None


_ROLES = {
    InstitutionPolicySnapshot: AuthorityRole.ISSUE_POLICY,
    PolicyApproval: AuthorityRole.APPROVE_POLICY,
    RouteMapping: AuthorityRole.MAP_ROUTE,
    ExtentAttestation: AuthorityRole.BIND_EXTENT,
    AuxiliaryAssetAttestation: AuthorityRole.BIND_EXTENT,
    ClassificationEvidence: AuthorityRole.CLASSIFY,
    RecipientAccessEvidence: AuthorityRole.ATTEST_ACCESS,
    ImpactEvidence: AuthorityRole.ATTEST_IMPACT,
    TargetCriterionEvidence: AuthorityRole.CLASSIFY,
}


class InMemorySyntheticLedger:
    """Serializes trusted synthetic publication, attachment and verification."""

    def __init__(
        self,
        store: InMemoryEvidenceStore,
        *,
        clock: Callable[[], datetime] = _utc_now,
        proof_registry: RuleRegistry = DEFAULT_INFERENCE_REGISTRY,
        impact_standards: tuple[ImpactStandard, ...] = (),
    ) -> None:
        self._store = store
        self._clock = clock
        self._proof_registry = RuleRegistry.model_validate(proof_registry)
        self._impact_standards = frozenset(
            ImpactStandard.model_validate(s) for s in impact_standards
        )
        self._ledger_id = uuid4()
        self._lock = RLock()
        self._generation = 0
        self._last_now: datetime | None = None
        self._grants: dict[UUID, AuthorityGrant] = {}
        self._credentials: dict[IssuerCredential, UUID] = {}
        self._revoked_grants: set[UUID] = set()
        self._records: dict[UUID, LedgerRecord] = {}
        self._revoked: set[UUID] = set()
        self._published: dict[tuple[str, str], LedgerReference] = {}
        self._active: dict[PolicyScope, LedgerReference] = {}
        self._activated: set[UUID] = set()
        self._routes: dict[ScopeKey, LedgerReference] = {}
        self._classifications: dict[UUID, list[LedgerRecord]] = {}
        self._assets: dict[tuple[str, VersionReference], str] = {}
        self._input_assets: dict[tuple[PolicyScope, ScopeKey, UUID], AssetReference] = {}
        self._extents: dict[
            tuple[PolicyScope, tuple[object, ...], ExtentKind], InformationExtent
        ] = {}
        self._issued: dict[int, _IssuedObject] = {}
        self._released: SimpleQueue[tuple[int, ReferenceType[BaseSchema]]] = SimpleQueue()

    @classmethod
    def bootstrap(
        cls,
        store: InMemoryEvidenceStore,
        grants: Iterable[AuthorityGrant],
        *,
        clock: Callable[[], datetime] = _utc_now,
        proof_registry: RuleRegistry = DEFAULT_INFERENCE_REGISTRY,
        impact_standards: tuple[ImpactStandard, ...] = (),
    ) -> tuple[Self, dict[UUID, IssuerCredential]]:
        """Wire configured root grants at the synthetic service's trusted startup."""
        ledger = cls(
            store, clock=clock, proof_registry=proof_registry, impact_standards=impact_standards
        )
        credentials = {}
        for original in grants:
            grant = AuthorityGrant.model_validate(original)
            if grant.parent_id is not None or grant.grant_id in credentials:
                raise EvidenceVerificationError("invalid configured root grant")
            credentials[grant.grant_id] = ledger._add_grant(grant)
        return ledger, credentials

    def _now(self) -> datetime:
        now = self._clock()
        if not isinstance(now, datetime) or now.utcoffset() is None:
            raise EvidenceVerificationError("trusted clock requires an aware timestamp")
        now = now.astimezone(UTC)
        if self._last_now is not None and now < self._last_now:
            raise EvidenceVerificationError("trusted clock moved backwards")
        self._last_now = now
        return now

    def verifies_registry(self, registry: RuleRegistry) -> bool:
        """Bind approved rule references to the actual registered rule definitions."""
        return registry == self._proof_registry

    def _add_grant(self, grant: AuthorityGrant) -> IssuerCredential:
        credential = IssuerCredential()
        self._grants[grant.grant_id] = grant
        self._credentials[credential] = grant.grant_id
        self._generation += 1
        return credential

    def _grant_chain(self, grant: AuthorityGrant) -> Iterable[AuthorityGrant]:
        while True:
            yield grant
            if grant.parent_id is None:
                return
            grant = self._grants[grant.parent_id]

    def _grant_status(
        self,
        grant: AuthorityGrant,
        now: datetime,
        charge: Callable[[int], None] | None = None,
    ) -> ClassificationEvidenceStatus:
        for ancestor in self._grant_chain(grant):
            if charge is not None:
                charge(1)
            if ancestor.grant_id in self._revoked_grants:
                return Status.REVOKED
            if now >= ancestor.validity.ends_at:
                return Status.EXPIRED
            if now < ancestor.validity.starts_at:
                return Status.UNVERIFIED
        return Status.VERIFIED

    def _grant(
        self,
        credential: IssuerCredential,
        now: datetime,
        *,
        role: AuthorityRole | None = None,
        scope: PolicyScope | None = None,
        asset: AssetReference | None = None,
    ) -> AuthorityGrant:
        grant_id = (
            self._credentials.get(credential) if type(credential) is IssuerCredential else None
        )
        if grant_id is None:
            raise EvidenceVerificationError("issuer credential is unavailable")
        grant = self._grants[grant_id]
        if (
            self._grant_status(grant, now) is not Status.VERIFIED
            or (role is not None and grant.role is not role)
            or (scope is not None and grant.scope != scope)
            or (scope is not None and grant.asset is not None and grant.asset != asset)
        ):
            raise EvidenceVerificationError("issuer is not authorized for this operation")
        return grant

    def delegate(self, credential: IssuerCredential, delegated: AuthorityGrant) -> IssuerCredential:
        delegated = AuthorityGrant.model_validate(delegated)
        with self._lock:
            parent = self._grant(credential, self._now())
            if (
                not parent.may_delegate
                or delegated.parent_id != parent.grant_id
                or delegated.grant_id in self._grants
                or delegated.role is not parent.role
                or delegated.scope != parent.scope
                or not parent.validity.covers(delegated.validity)
                or (parent.asset is not None and delegated.asset != parent.asset)
            ):
                raise EvidenceVerificationError("delegation exceeds the issuing grant")
            return self._add_grant(delegated)

    def revoke_grant(self, credential: IssuerCredential, grant_id: UUID) -> None:
        with self._lock:
            grant = self._grant(credential, self._now())
            target = self._grants.get(grant_id)
            if target is None or not any(
                ancestor.grant_id == grant.grant_id for ancestor in self._grant_chain(target)
            ):
                raise EvidenceVerificationError("issuer cannot revoke this grant")
            if grant_id not in self._revoked_grants:
                self._revoked_grants.add(grant_id)
                self._generation += 1

    def _root_id(self, grant: AuthorityGrant) -> UUID:
        for ancestor in self._grant_chain(grant):
            if ancestor.parent_id is None:
                return ancestor.grant_id
        raise RuntimeError("root grant unavailable")

    def _raw(self, reference: LedgerReference) -> LedgerRecord | None:
        if reference.domain is not TrustDomain.SYNTHETIC or reference.ledger_id != self._ledger_id:
            return None
        record = self._records.get(reference.record_id)
        if record is None or record.issuance.reference != reference or not _record_is_bound(record):
            return None
        return record

    def lookup(self, reference: LedgerReference) -> LedgerRecord | None:
        """Return the immutable record, including entries kept for audit after revocation."""
        reference = LedgerReference.model_validate(reference)
        with self._lock:
            record = self._raw(reference)
            return LedgerRecord.model_validate(record) if record is not None else None

    def record_status(self, candidate: LedgerRecord) -> ClassificationEvidenceStatus:
        """Check exact stored content and grant liveness in this ledger."""
        try:
            candidate = LedgerRecord.model_validate(candidate)
        except ValidationError:
            return Status.UNVERIFIED
        with self._lock:
            record = self._raw(candidate.issuance.reference)
            if record is None or not _record_is_bound(candidate):
                return Status.UNVERIFIED
            return self._state(record, self._now())

    def _state(
        self,
        record: LedgerRecord,
        now: datetime,
        charge: Callable[[int], None] | None = None,
    ) -> ClassificationEvidenceStatus:
        issued = record.issuance
        if issued.reference.record_id in self._revoked:
            return Status.REVOKED
        if self._raw(issued.reference) is None or now < issued.issued_at:
            return Status.UNVERIFIED
        grant = self._grants.get(issued.grant_id)
        if (
            grant is None
            or grant.issuer_id != issued.issuer_id
            or grant.role is not _ROLES[type(record.value)]
            or grant.scope != _value_scope(record.value)
            or (grant.asset is not None and grant.asset != _value_asset(record.value))
            or not grant.validity.contains(issued.issued_at)
        ):
            return Status.UNVERIFIED
        state = self._grant_status(grant, now, charge)
        if state is not Status.VERIFIED:
            return state
        if now >= record.value.validity.ends_at:
            return Status.EXPIRED
        return Status.VERIFIED if record.value.validity.contains(now) else Status.UNVERIFIED

    def _make_record(
        self, grant: AuthorityGrant, value: EvidenceValue, now: datetime
    ) -> LedgerRecord:
        record_id = uuid4()
        domain = TrustDomain.SYNTHETIC
        digest = _record_digest(
            self._ledger_id, record_id, domain, grant.grant_id, grant.issuer_id, now, value
        )
        return LedgerRecord(
            issuance=Issuance(
                grant_id=grant.grant_id,
                issuer_id=grant.issuer_id,
                issued_at=now,
                reference=LedgerReference(
                    ledger_id=self._ledger_id,
                    record_id=record_id,
                    digest=digest,
                    domain=domain,
                ),
            ),
            value=value,
        )

    def _commit(self, record: LedgerRecord) -> LedgerRecord:
        self._records[record.issuance.reference.record_id] = record
        self._generation += 1
        return LedgerRecord.model_validate(record)

    def issue(self, credential: IssuerCredential, value: EvidenceValue) -> LedgerRecord:
        """Publish a policy or attest a classification, route, access or impact record."""
        value_type = type(value)
        if value_type not in _ROLES or value_type in (
            PolicyApproval,
            ExtentAttestation,
            AuxiliaryAssetAttestation,
        ):
            raise EvidenceVerificationError("record requires a dedicated issuance operation")
        value = value_type.model_validate(value)
        with self._lock:
            now = self._now()
            scope = _value_scope(value)
            asset = _value_asset(value)
            grant = self._grant(credential, now, role=_ROLES[value_type], scope=scope, asset=asset)
            if now >= value.validity.ends_at:
                raise EvidenceVerificationError("cannot issue expired evidence")
            if asset is not None:
                self._require_asset(scope, asset, registered=True)
            record = self._make_record(grant, value, now)
            if isinstance(value, InstitutionPolicySnapshot):
                self._publish(record, value)
            elif isinstance(value, ClassificationEvidence):
                if value.occurrence is not None and not any(
                    isinstance(item.value, ExtentAttestation)
                    and item.value.scope == value.scope
                    and item.value.binding
                    == ExtentBinding(extent=value.extent, occurrence=value.occurrence)
                    and self._state(item, now) is Status.VERIFIED
                    for item in self._records.values()
                ):
                    raise EvidenceVerificationError("classification occurrence is not attested")
                self._revise(record, grant, value)
            elif isinstance(value, RouteMapping):
                self._map_route(record, value)
            elif isinstance(value, RecipientAccessEvidence) and value.observed_at > now:
                raise EvidenceVerificationError("access observation cannot be issued in the future")
            elif isinstance(value, ImpactEvidence):
                if value.context.standard not in self._impact_standards:
                    raise EvidenceVerificationError("unsupported impact standard")
                if value.context.assessed_at > now:
                    raise EvidenceVerificationError(
                        "impact observation cannot be issued in the future"
                    )
            elif isinstance(value, TargetCriterionEvidence):
                self._verify_target_policy(value, now)
            return self._commit(record)

    def _verify_target_policy(self, evidence: TargetCriterionEvidence, now: datetime) -> None:
        active = self._active_policy(evidence.scope, now)
        if active is None or active[0].issuance.reference != evidence.policy:
            raise EvidenceVerificationError("target criterion requires the current approved policy")
        policy = active[0].value
        assert isinstance(policy, InstitutionPolicySnapshot)
        criterion_matches = any(
            criterion.criterion_id == evidence.basis.institution_criterion
            and criterion.official == evidence.basis.official
            for criterion in policy.criteria
        )
        output_grade = evidence.purpose is TargetCriterionPurpose.EXISTING_CLASSIFICATION
        extent = evidence.target.linked_extent
        if (
            not criterion_matches
            or (
                output_grade
                and evidence.classification_policy not in policy.classification_policies
            )
            or (
                extent is not None
                and not any(
                    isinstance(item.value, ExtentAttestation)
                    and item.value.scope == evidence.scope
                    and item.value.binding == extent
                    and self._state(item, now) is Status.VERIFIED
                    for item in self._records.values()
                )
            )
        ):
            raise EvidenceVerificationError("target criterion is not valid in this policy scope")

    def _require_asset(
        self,
        scope: PolicyScope,
        asset: AssetReference,
        *,
        registered: bool = False,
    ) -> None:
        expected = self._assets.get((scope.institution_id, asset.asset))
        if expected is None:
            if registered:
                raise EvidenceVerificationError("asset must be bound by the asset authority")
        elif not compare_digest(expected, asset.content_digest):
            raise EvidenceVerificationError("asset version already binds different content")

    def bind_auxiliary(
        self,
        credential: IssuerCredential,
        value: AuxiliaryAssetAttestation,
        *,
        content: str,
    ) -> LedgerRecord:
        """Bind approved independent auxiliary content without storing its original text."""
        value = AuxiliaryAssetAttestation.model_validate(value)
        with self._lock:
            now = self._now()
            grant = self._grant(
                credential,
                now,
                role=AuthorityRole.BIND_EXTENT,
                scope=value.scope,
                asset=value.asset,
            )
            if now >= value.validity.ends_at or not compare_digest(
                text_digest(content),
                value.asset.content_digest,
            ):
                raise EvidenceVerificationError(
                    "auxiliary asset content or validity is unavailable"
                )
            self._require_asset(value.scope, value.asset)
            record = self._make_record(grant, value, now)
            self._assets[(value.scope.institution_id, value.asset.asset)] = (
                value.asset.content_digest
            )
            return self._commit(record)

    def _publish(self, record: LedgerRecord, value: InstitutionPolicySnapshot) -> None:
        key = (value.scope.institution_id, value.policy.identifier)
        previous = self._published.get(key)
        if previous is not None:
            predecessor = self._records[previous.record_id].value
            assert isinstance(predecessor, InstitutionPolicySnapshot)
            if (
                value.policy.version <= predecessor.policy.version
                or value.scope != predecessor.scope
            ):
                raise EvidenceVerificationError("policy rewrite, rollback or scope change")
        proofs = {(item.rule_id, item.version) for item in self._proof_registry.rules}
        for rule in value.rules:
            if (
                rule.proof.registry_version != self._proof_registry.version
                or (rule.proof.rule_id, rule.proof.rule_version) not in proofs
            ):
                raise EvidenceVerificationError("unregistered proof rule")
            if rule.comparison is not None and rule.comparison not in self._impact_standards:
                raise EvidenceVerificationError("unsupported impact standard")
        self._published[key] = record.issuance.reference

    def approve_policy(
        self, credential: IssuerCredential, publication: LedgerReference
    ) -> LedgerRecord:
        publication = LedgerReference.model_validate(publication)
        with self._lock:
            now = self._now()
            record = self._raw(publication)
            if record is None or not isinstance(record.value, InstitutionPolicySnapshot):
                raise EvidenceVerificationError("policy publication is unavailable")
            policy = record.value
            grant = self._grant(
                credential, now, role=AuthorityRole.APPROVE_POLICY, scope=policy.scope
            )
            key = (policy.scope.institution_id, policy.policy.identifier)
            issuer = self._grants[record.issuance.grant_id]
            issuing_parties = {item.issuer_id for item in self._grant_chain(issuer)}
            approving_parties = {item.issuer_id for item in self._grant_chain(grant)}
            if (
                self._published.get(key) != publication
                or publication.record_id in self._activated
                or self._state(record, now) is not Status.VERIFIED
                or issuing_parties & approving_parties
            ):
                raise EvidenceVerificationError("policy is not eligible for independent activation")
            previous = self._active.get(policy.scope)
            if previous is not None:
                approval = self._records[previous.record_id]
                assert isinstance(approval.value, PolicyApproval)
                old = self._records[approval.value.publication.record_id]
                assert isinstance(old.value, InstitutionPolicySnapshot)
                if self._active_policy(policy.scope, now) is not None and (
                    old.value.policy.identifier != policy.policy.identifier
                ):
                    raise EvidenceVerificationError("different policies overlap for the same scope")
            approval = self._make_record(
                grant,
                PolicyApproval(
                    scope=policy.scope, publication=publication, validity=policy.validity
                ),
                now,
            )
            self._active[policy.scope] = approval.issuance.reference
            self._activated.add(publication.record_id)
            return self._commit(approval)

    def _active_policy(
        self,
        scope: PolicyScope,
        now: datetime,
    ) -> tuple[LedgerRecord, LedgerRecord] | None:
        current = self._active.get(scope)
        if current is None:
            return None
        approval = self._records[current.record_id]
        assert isinstance(approval.value, PolicyApproval)
        published = self._records[approval.value.publication.record_id]
        if (
            self._state(approval, now) is not Status.VERIFIED
            or self._state(published, now) is not Status.VERIFIED
        ):
            return None
        return published, approval

    def _revise(
        self,
        record: LedgerRecord,
        grant: AuthorityGrant,
        value: ClassificationEvidence,
    ) -> None:
        revisions = self._classifications.get(value.lineage_id)
        if revisions is None:
            if value.revision != 1:
                raise EvidenceVerificationError("classification correction has no original")
            self._classifications[value.lineage_id] = [record]
            return
        previous = revisions[-1]
        old = previous.value
        assert isinstance(old, ClassificationEvidence)
        owner = self._grants[previous.issuance.grant_id]
        if (
            value.revision != old.revision + 1
            or value.supersedes != previous.issuance.reference
            or value.scope != old.scope
            or value.extent != old.extent
            or value.occurrence != old.occurrence
            or self._root_id(grant) != self._root_id(owner)
        ):
            raise EvidenceVerificationError(
                "classification correction must continue its exact lineage"
            )
        revisions.append(record)

    def _map_route(self, record: LedgerRecord, mapping: RouteMapping) -> None:
        scope = mapping.boundary.scope
        previous = self._routes.get(scope)
        if previous is not None:
            old = self._records[previous.record_id].value
            assert isinstance(old, RouteMapping)
            if mapping.business != old.business:
                raise EvidenceVerificationError(
                    "verified session scope has a different business function"
                )
            if mapping.boundary.route.version <= old.boundary.route.version:
                raise EvidenceVerificationError("route mapping rewrite or rollback")
        self._routes[scope] = record.issuance.reference

    def _active_route(self, scope: ScopeKey, now: datetime) -> LedgerRecord | None:
        reference = self._routes.get(scope)
        if reference is None:
            return None
        record = self._raw(reference)
        if record is None or self._state(record, now) is not Status.VERIFIED:
            return None
        return record

    def revoke(self, credential: IssuerCredential, reference: LedgerReference) -> None:
        reference = LedgerReference.model_validate(reference)
        with self._lock:
            now = self._now()
            record = self._raw(reference)
            if record is None:
                raise EvidenceVerificationError("record is unavailable")
            grant = self._grant(
                credential,
                now,
                role=_ROLES[type(record.value)],
                scope=_value_scope(record.value),
                asset=_value_asset(record.value),
            )
            owner = self._grants[record.issuance.grant_id]
            if self._root_id(grant) != self._root_id(owner):
                raise EvidenceVerificationError(
                    "issuer cannot revoke a different authority lineage"
                )
            if reference.record_id not in self._revoked:
                self._revoked.add(reference.record_id)
                self._generation += 1

    def bind_extent(
        self,
        credential: IssuerCredential,
        value: ExtentAttestation,
        *,
        pending: PendingExposure | None = None,
    ) -> LedgerRecord:
        value = ExtentAttestation.model_validate(value)
        pending = PendingExposure.model_validate(pending) if pending is not None else None
        binding = value.binding
        with self._lock:
            now = self._now()
            asset = binding.extent.asset
            grant = self._grant(
                credential,
                now,
                role=AuthorityRole.BIND_EXTENT,
                scope=value.scope,
                asset=asset,
            )
            view = self._store.snapshot(binding.occurrence.scope)
            route = self._active_route(binding.occurrence.scope, now)
            if (
                now >= value.validity.ends_at
                or route is None
                or not isinstance(route.value, RouteMapping)
                or route.value.scope != value.scope
                or (pending is not None and pending.observed_at > now)
                or view.token is None
                or value.scope.institution_id != binding.occurrence.scope.organization_id
                or value.scope.recipient_scope_id != binding.occurrence.scope.recipient_scope_id
                or not self._extent_matches(binding, value.scope.route_id, view, pending, now)
                or not self._store.snapshot_is_current(view.token, pending=pending)
            ):
                raise EvidenceVerificationError("asset does not match a trusted exact occurrence")
            self._require_asset(value.scope, asset)
            input_key = (value.scope, binding.occurrence.scope, binding.occurrence.input_id)
            previous_asset = self._input_assets.get(input_key)
            if previous_asset is not None and previous_asset != asset:
                raise EvidenceVerificationError(
                    "an original input cannot be remapped to an asset alias"
                )
            key = (value.scope, binding.original_key, binding.extent.kind)
            previous = self._extents.get(key)
            if previous is not None and (
                previous.asset != binding.extent.asset
                or previous.content_digest != binding.extent.content_digest
                or previous.field_path != binding.extent.field_path
            ):
                raise EvidenceVerificationError(
                    "an exact source selector cannot be remapped to an alias"
                )
            record = self._make_record(grant, value, now)
            self._assets[(value.scope.institution_id, asset.asset)] = asset.content_digest
            self._input_assets[input_key] = asset
            self._extents[key] = binding.extent
            return self._commit(record)

    @staticmethod
    def _payload(
        occurrence: ExposureOccurrence,
        history: EvidenceSnapshot,
        pending: PendingExposure | None,
    ) -> tuple[InputData, AnalysisResult | None, datetime] | None:
        if occurrence.kind is OccurrenceKind.CURRENT:
            if pending is not None and occurrence == _pending_occurrence(pending):
                return pending.input, pending.analysis, pending.observed_at
            return None
        for retained in history.confirmed:
            receipt = retained.receipt
            if (
                receipt.state is ExposureState.SENT_CONFIRMED
                and receipt.scope == occurrence.scope
                and receipt.operation_id == occurrence.operation_id
                and receipt.event_id == occurrence.event_id
                and retained.input.input_id == occurrence.input_id
                and receipt.actual_analysis_id == occurrence.analysis_id
            ):
                return retained.input, retained.analysis, receipt.observed_at
        return None

    @classmethod
    def _extent_matches(
        cls,
        binding: ExtentBinding,
        route_id: str,
        view: EvidenceSnapshot,
        pending: PendingExposure | None,
        now: datetime,
    ) -> bool:
        payload = cls._payload(binding.occurrence, view, pending)
        if payload is None:
            return False
        source, analysis, observed_at = payload
        extent = binding.extent
        if (
            observed_at > now
            or source.context.destination_id != route_id
            or not compare_digest(
                text_digest(source.text),
                extent.asset.content_digest,
            )
        ):
            return False
        if extent.kind is ExtentKind.WHOLE:
            return True
        if any(span.end > len(source.text) for span in extent.spans):
            return False
        if extent.kind is ExtentKind.CLAIM and (
            analysis is None
            or not any(
                statement.statement_id == extent.statement_id
                and statement.origin is StatementOrigin.EXTRACTED
                and statement.source_spans == extent.spans
                for statement in analysis.statements
            )
        ):
            return False
        return compare_digest(extent.content_digest, selected_content_digest(source, extent.spans))

    def _next_change(
        self,
        now: datetime,
        policy: InstitutionPolicySnapshot,
        history: EvidenceSnapshot,
        charge: Callable[[int], None] | None = None,
    ) -> datetime:
        if charge is not None:
            charge(len(self._grants) + len(self._records) + len(history.confirmed))
        candidates = [_deadline(now, policy.limits.result_lifetime_seconds)]
        for grant in self._grants.values():
            candidates.extend((grant.validity.starts_at, grant.validity.ends_at))
        for record in self._records.values():
            value = record.value
            candidates.extend((value.validity.starts_at, value.validity.ends_at))
            if isinstance(value, RecipientAccessEvidence):
                candidates.append(_deadline(value.observed_at, value.freshness_seconds))
        for retained in history.confirmed:
            candidates.append(_deadline(retained.receipt.observed_at, policy.observation_seconds))
            candidates.append(_deadline(retained.receipt.observed_at, policy.retention_seconds))
        return min(when for when in candidates if when > now)

    def pin(
        self,
        business: BusinessFunction,
        pending: PendingExposure,
        *,
        charge: Callable[[int], None] | None = None,
        configure_limits: Callable[[PolicyLimits], None] | None = None,
    ) -> VerificationSnapshot:
        """Freeze current route, policy and the exact pending/history context for verification."""
        pending = PendingExposure.model_validate(pending)
        business = BusinessFunction.model_validate(business)
        with self._lock:
            now = self._now()
            route = self._active_route(pending.scope, now)
            if (
                route is None
                or not isinstance(route.value, RouteMapping)
                or route.value.business != business
                or route.value.boundary.route.identifier != pending.input.context.destination_id
            ):
                raise EvidenceVerificationError("trusted route is unavailable")
            selected = self._active_policy(route.value.scope, now)
            if selected is None and configure_limits is None:
                raise EvidenceVerificationError("approved applicable policy is unavailable")
            history = self._store.snapshot(pending.scope)
            if (
                history.token is None
                or pending.observed_at > now
                or not self._store.snapshot_is_current(history.token, pending=pending)
            ):
                raise EvidenceVerificationError(
                    "exact staged attempt or history time is unavailable"
                )
            binding = AssessmentBinding(
                business=business,
                boundary=route.value.boundary,
                current=_pending_occurrence(pending),
                current_digest=_digest("n2sf-risk/v1/pending", pending),
                history=history.token,
            )
            if selected is None:
                raise PolicyUnavailableError(binding, now)
            policy, approval = selected
            assert isinstance(policy.value, InstitutionPolicySnapshot)
            try:
                if configure_limits is not None:
                    configure_limits(policy.value.limits)
                if charge is not None:
                    charge(len(history.confirmed))
                if any(retained.receipt.observed_at > now for retained in history.confirmed):
                    raise EvidenceVerificationError(
                        "exact staged attempt or history time is unavailable"
                    )
                expires_at = self._next_change(now, policy.value, history, charge)
            except EvidenceBudgetError as exc:
                # This envelope is usable for diagnostics only. It was never sealed.
                expires_at = min(
                    policy.value.validity.ends_at,
                    _deadline(now, policy.value.limits.result_lifetime_seconds),
                )
                exc.diagnostic_snapshot = VerificationSnapshot(
                    binding=binding,
                    policy=policy,
                    approval=approval.issuance.reference,
                    route=route.issuance.reference,
                    generation=self._generation,
                    verified_at=now,
                    expires_at=expires_at,
                )
                raise
            snapshot = VerificationSnapshot(
                binding=binding,
                policy=policy,
                approval=approval.issuance.reference,
                route=route.issuance.reference,
                generation=self._generation,
                verified_at=now,
                expires_at=expires_at,
            )
            if self._now() >= snapshot.expires_at or not self._store.snapshot_is_current(
                history.token,
                pending=pending,
            ):
                raise EvidenceVerificationError("verification context changed during capture")
            return self._seal(snapshot, pending=_Pinned(pending, history))

    def _seal[T: BaseSchema](
        self,
        value: T,
        *,
        pending: _Pinned | None = None,
        snapshot: VerificationSnapshot | None = None,
    ) -> T:
        self._reap_released()
        key = id(value)
        enqueue_release = self._released.put

        def release(reference: ReferenceType[BaseSchema]) -> None:
            enqueue_release((key, reference))

        self._issued[key] = _IssuedObject(
            ref(value, release),
            _digest("n2sf-risk/v1/verified", value),
            pending,
            snapshot,
        )
        return value

    def _reap_released(self) -> None:
        # Never acquire the ledger lock from a weakref callback.
        for _ in range(self._released.qsize()):
            try:
                key, reference = self._released.get_nowait()
            except Empty:
                break
            issued = self._issued.get(key)
            if issued is not None and issued.value is reference:
                del self._issued[key]

    def _sealed(self, value: BaseSchema) -> _IssuedObject | None:
        self._reap_released()
        issued = self._issued.get(id(value))
        if issued is None or issued.value() is not value:
            return None
        try:
            if compare_digest(issued.digest, _digest("n2sf-risk/v1/verified", value)):
                return issued
        except (ValueError, TypeError, AttributeError):
            pass
        return None

    def _current(self, snapshot: VerificationSnapshot, now: datetime) -> _Pinned | None:
        issued = self._sealed(snapshot)
        if (
            issued is None
            or issued.pending is None
            or snapshot.generation != self._generation
            or not snapshot.verified_at <= now < snapshot.expires_at
            or not self._store.snapshot_is_current(
                snapshot.binding.history, pending=issued.pending.pending
            )
        ):
            return None
        return issued.pending

    def is_current(
        self,
        value: BaseSchema,
        *,
        snapshot: VerificationSnapshot | None = None,
    ) -> bool:
        """Revalidate a snapshot or a verification result bound to the expected snapshot."""
        with self._lock:
            try:
                now = self._now()
            except EvidenceVerificationError:
                return False
            if isinstance(value, VerificationSnapshot):
                return (snapshot is None or snapshot is value) and self._current(
                    value, now
                ) is not None
            if snapshot is None:
                return False
            issued = self._sealed(value)
            return (
                issued is not None
                and issued.snapshot is snapshot
                and self._current(snapshot, now) is not None
            )

    def _require_current(self, snapshot: VerificationSnapshot, now: datetime) -> _Pinned:
        pinned = self._current(snapshot, now)
        if pinned is None:
            raise EvidenceVerificationError("verification snapshot is stale or unauthenticated")
        return pinned

    def assessment_evidence(
        self,
        snapshot: VerificationSnapshot,
        charge: Callable[[int], None],
    ) -> AssessmentEvidence:
        """Read the complete active set in the pinned scope, including contradictory records."""
        with self._lock:
            self._require_current(snapshot, self._now())
            now = snapshot.verified_at
            policy = snapshot.policy.value
            assert isinstance(policy, InstitutionPolicySnapshot)
            records, extents, classifications = [], [], []
            windows = {}
            for record in self._records.values():
                charge(1)
                value = record.value
                if (
                    not isinstance(
                        value,
                        (
                            ExtentAttestation,
                            RecipientAccessEvidence,
                            ImpactEvidence,
                            TargetCriterionEvidence,
                        ),
                    )
                    or _value_scope(value) != policy.scope
                ):
                    continue
                if isinstance(value, ImpactEvidence):
                    charge(len(value.facts))
                elif isinstance(value, RecipientAccessEvidence):
                    charge(len(value.means) + len(value.extent.spans))
                if self._state(record, now, charge) is not Status.VERIFIED:
                    continue
                windows[record.issuance.reference] = self._record_window(record, charge)
                if isinstance(value, ExtentAttestation):
                    if value.binding.occurrence.scope == snapshot.binding.boundary.scope:
                        extents.append(record)
                elif isinstance(value, RecipientAccessEvidence):
                    if value.boundary == snapshot.binding.boundary and (
                        value.observed_at
                        <= now
                        < _deadline(value.observed_at, value.freshness_seconds)
                    ):
                        records.append(record)
                elif isinstance(value, TargetCriterionEvidence):
                    if value.policy == snapshot.policy.issuance.reference:
                        records.append(record)
                elif value.context.boundary == snapshot.binding.boundary:
                    if value.context.assessed_at <= now:
                        records.append(record)
            for revisions in self._classifications.values():
                charge(len(revisions))
                record = self._effective_classification(revisions, now)
                value = record.value
                assert isinstance(value, ClassificationEvidence)
                if value.scope == policy.scope:
                    state = self._state(record, now, charge)
                    classifications.append((record, state))
                    if state is Status.VERIFIED:
                        windows[record.issuance.reference] = self._record_window(record, charge)
            self._require_current(snapshot, self._now())
            return AssessmentEvidence(
                tuple(records),
                tuple(extents),
                tuple(classifications),
                windows,
            )

    def _record_window(self, record: LedgerRecord, charge: Callable[[int], None]) -> ValidityWindow:
        starts = [record.issuance.issued_at, record.value.validity.starts_at]
        ends = [record.value.validity.ends_at]
        for grant in self._grant_chain(self._grants[record.issuance.grant_id]):
            charge(1)
            starts.append(grant.validity.starts_at)
            ends.append(grant.validity.ends_at)
        return ValidityWindow(starts_at=max(starts), ends_at=min(ends))

    def _seal_assessment(
        self,
        snapshot: VerificationSnapshot,
        result: RiskAssessmentResult,
        publish: Callable[[], bool],
    ) -> bool:
        """Keep the ledger generation stable through registration of the sealed assessment."""
        with self._lock:
            now = self._now()
            self._require_current(snapshot, now)
            if (
                result.binding != snapshot.binding
                or result.policy != snapshot.policy.issuance.reference
                or not result.evaluated_at == snapshot.verified_at <= now
                or not now < result.expires_at <= snapshot.expires_at
            ):
                raise EvidenceVerificationError("assessment does not match the pinned evaluation")
            self._seal(result, snapshot=snapshot)
            published = False
            try:
                published = publish()
                return published
            finally:
                if not published:
                    del self._issued[id(result)]

    def _assessment_is_current(
        self, snapshot: VerificationSnapshot, result: RiskAssessmentResult, pending: PendingExposure
    ) -> bool:
        with self._lock:
            try:
                now = self._now()
            except EvidenceVerificationError:
                return False
            pinned = self._current(snapshot, now)
            issued = self._sealed(result)
            return (
                pinned is not None
                and pinned.pending == pending
                and issued is not None
                and issued.snapshot is snapshot
                and result.evaluated_at <= now < result.expires_at
            )

    def _binding_state(
        self,
        snapshot: VerificationSnapshot,
        binding: ExtentBinding,
        pinned: _Pinned,
        now: datetime,
    ) -> ClassificationEvidenceStatus:
        boundary = snapshot.binding.boundary
        if binding.occurrence.scope != boundary.scope:
            return Status.OUT_OF_SCOPE
        scope = boundary.policy_scope(snapshot.binding.business)
        policy = snapshot.policy.value
        assert isinstance(policy, InstitutionPolicySnapshot)
        if binding.occurrence.kind is OccurrenceKind.CONFIRMED and not any(
            retained.receipt.event_id == binding.occurrence.event_id
            and retained.receipt.observed_at
            <= now
            < _deadline(retained.receipt.observed_at, policy.observation_seconds)
            for retained in pinned.history.confirmed
        ):
            return Status.OUT_OF_SCOPE
        if not self._extent_matches(binding, scope.route_id, pinned.history, pinned.pending, now):
            return Status.OUT_OF_SCOPE
        candidates = [
            self._state(record, now)
            for record in self._records.values()
            if isinstance(record.value, ExtentAttestation)
            and record.value.scope == scope
            and record.value.binding == binding
        ]
        return _choose_status(candidates, default=Status.UNVERIFIED)

    def _classification(
        self,
        snapshot: VerificationSnapshot,
        binding: ExtentBinding,
        pinned: _Pinned,
        now: datetime,
    ) -> ClassificationCheck:
        state = self._binding_state(snapshot, binding, pinned, now)
        if state is not Status.VERIFIED:
            return ClassificationCheck(binding=binding, status=state)
        policy = snapshot.policy.value
        assert isinstance(policy, InstitutionPolicySnapshot)
        scope = policy.scope
        equivalent = {
            record.value.binding.extent
            for record in self._records.values()
            if isinstance(record.value, ExtentAttestation)
            and record.value.scope == scope
            and record.value.binding.original_key == binding.original_key
            and self._state(record, now) is Status.VERIFIED
        }
        candidates = []
        for revisions in self._classifications.values():
            effective = self._effective_classification(revisions, now)
            claim = effective.value
            assert isinstance(claim, ClassificationEvidence)
            if claim.extent in equivalent and claim.scope == scope:
                candidates.append((effective, self._state(effective, now)))
        return self.assess_classification(binding, policy, candidates)

    @staticmethod
    def _effective_classification(revisions: list[LedgerRecord], now: datetime) -> LedgerRecord:
        return next(
            (record for record in reversed(revisions) if record.value.validity.starts_at <= now),
            revisions[0],
        )

    @staticmethod
    def assess_classification(
        binding: ExtentBinding,
        policy: InstitutionPolicySnapshot,
        candidates: Iterable[tuple[LedgerRecord, ClassificationEvidenceStatus]],
    ) -> ClassificationCheck:
        exact_support = []
        equivalent_support = []
        rejected = []
        grades = set()
        applicable = []
        for effective, state in candidates:
            claim = effective.value
            assert isinstance(claim, ClassificationEvidence)
            if claim.occurrence in (binding.occurrence, None):
                applicable.append((effective, claim, state))
        for effective, claim, state in applicable:
            exact = claim.extent == binding.extent
            if state is not Status.VERIFIED:
                if exact:
                    rejected.append(state)
            elif claim.classification_policy not in policy.classification_policies or not any(
                criterion.criterion_id == claim.basis.institution_criterion
                and criterion.official == claim.basis.official
                for criterion in policy.criteria
            ):
                if exact:
                    rejected.append(Status.UNVERIFIED)
            else:
                grades.add(claim.grade)
                support = exact_support if exact else equivalent_support
                support.append(effective.issuance.reference)
        if len(grades) > 1:
            return ClassificationCheck(
                binding=binding,
                status=Status.CONFLICT,
                evidence=tuple(exact_support + equivalent_support),
            )
        if exact_support:
            return ClassificationCheck(
                binding=binding,
                status=Status.VERIFIED,
                grade=grades.pop(),
                evidence=tuple(exact_support),
            )
        return ClassificationCheck(
            binding=binding, status=_choose_status(rejected, default=Status.MISSING)
        )

    def classify(
        self, snapshot: VerificationSnapshot, binding: ExtentBinding
    ) -> ClassificationCheck:
        binding = ExtentBinding.model_validate(binding)
        with self._lock:
            now = self._now()
            pinned = self._require_current(snapshot, now)
            result = self._classification(snapshot, binding, pinned, now)
            self._require_current(snapshot, self._now())
            return self._seal(result, snapshot=snapshot)

    def recipient_access(
        self,
        snapshot: VerificationSnapshot,
        extent: InformationExtent,
        *,
        occurrence: ExposureOccurrence | None = None,
    ) -> AccessCheck:
        extent = InformationExtent.model_validate(extent)
        occurrence = (
            ExposureOccurrence.model_validate(occurrence) if occurrence is not None else None
        )
        with self._lock:
            now = self._now()
            pinned = self._require_current(snapshot, now)
            if occurrence is None:
                location_verified = self._auxiliary_current(snapshot, extent, now)
            else:
                location_verified = (
                    self._binding_state(
                        snapshot,
                        ExtentBinding(extent=extent, occurrence=occurrence),
                        pinned,
                        now,
                    )
                    is Status.VERIFIED
                )
            status = AccessStatus.UNKNOWN
            visible = excluded = ()
            if location_verified:
                payload = (
                    self._payload(occurrence, pinned.history, pinned.pending)
                    if occurrence is not None
                    else None
                )
                status, visible, excluded = self._recipient_access(
                    snapshot,
                    extent,
                    occurrence,
                    now,
                    occurred_at=payload[2] if payload else None,
                )
            result = AccessCheck(
                business=snapshot.binding.business,
                boundary=snapshot.binding.boundary,
                extent=extent,
                occurrence=occurrence,
                status=status,
                visible_evidence=visible,
                exclusion_evidence=excluded,
            )
            self._require_current(snapshot, self._now())
            return self._seal(result, snapshot=snapshot)

    def _auxiliary_current(
        self,
        snapshot: VerificationSnapshot,
        extent: InformationExtent,
        now: datetime,
    ) -> bool:
        scope = snapshot.binding.boundary.policy_scope(snapshot.binding.business)
        return extent.kind is ExtentKind.WHOLE and any(
            isinstance(record.value, AuxiliaryAssetAttestation)
            and record.value.scope == scope
            and record.value.asset == extent.asset
            and self._state(record, now) is Status.VERIFIED
            for record in self._records.values()
        )

    def _recipient_access(
        self,
        snapshot: VerificationSnapshot,
        extent: InformationExtent,
        occurrence: ExposureOccurrence | None,
        now: datetime,
        *,
        occurred_at: datetime | None,
    ) -> tuple[AccessStatus, tuple[LedgerReference, ...], tuple[LedgerReference, ...]]:
        policy = snapshot.policy.value
        assert isinstance(policy, InstitutionPolicySnapshot)
        outside_retention = (
            occurrence is not None
            and occurrence.kind is OccurrenceKind.CONFIRMED
            and occurred_at is not None
            and now >= _deadline(occurred_at, policy.retention_seconds)
        )
        visible = []
        conditional = []
        excluded = []
        for record in self._records.values():
            item = record.value
            if (
                not isinstance(item, RecipientAccessEvidence)
                or item.business != snapshot.binding.business
                or item.boundary != snapshot.binding.boundary
                or item.extent != extent
                or self._state(record, now) is not Status.VERIFIED
                or not item.observed_at <= now < _deadline(item.observed_at, item.freshness_seconds)
            ):
                continue
            reference = record.issuance.reference
            if item.visibility is AccessVisibility.EXCLUDED and item.occurrence in (
                occurrence,
                None,
            ):
                excluded.append(reference)
            elif item.visibility is AccessVisibility.AVAILABLE and item.occurrence == occurrence:
                target = (
                    conditional
                    if item.kind in (AccessKind.CURRENT_ASSUMPTION, AccessKind.CONFIRMED_EXPOSURE)
                    else visible
                )
                if occurrence is not None and occurrence.kind is OccurrenceKind.CURRENT:
                    target = conditional
                if not outside_retention or target is conditional:
                    target.append(reference)
        if excluded:
            if visible or conditional:
                return AccessStatus.UNKNOWN, (), ()
            return AccessStatus.EXCLUDED, (), tuple(excluded)
        if visible:
            return AccessStatus.VERIFIED, tuple(visible), ()
        if conditional:
            return AccessStatus.CONDITIONAL, tuple(conditional), ()
        return AccessStatus.UNKNOWN, (), ()

    def impact_basis(
        self,
        snapshot: VerificationSnapshot,
        comparison: ImpactComparison,
    ) -> VerifiedImpactComparison:
        comparison = ImpactComparison.model_validate(comparison)
        with self._lock:
            now = self._now()
            pinned = self._require_current(snapshot, now)
            context = comparison.context
            policy = snapshot.policy.value
            assert isinstance(policy, InstitutionPolicySnapshot)
            if (
                context.business != snapshot.binding.business
                or context.boundary != snapshot.binding.boundary
                or context.assessed_at > snapshot.verified_at
                or not policy.validity.contains(context.assessed_at)
                or not any(rule.comparison == context.standard for rule in policy.rules)
                or any(
                    self._binding_state(snapshot, item, pinned, now) is not Status.VERIFIED
                    for item in comparison.individuals
                )
            ):
                raise EvidenceVerificationError("impact comparison context is not applicable")
            before = tuple(self._impact_record(item, context, now) for item in comparison.before)
            after = tuple(self._impact_record(item, context, now) for item in comparison.after)
            if {item.individual for item in before} != set(comparison.individuals) or any(
                item.combined != comparison.combined for item in after
            ):
                raise EvidenceVerificationError(
                    "impact observations refer to different comparison subjects"
                )
            result = VerifiedImpactComparison(comparison=comparison, before=before, after=after)
            self._require_current(snapshot, self._now())
            return self._seal(result, snapshot=snapshot)

    def _impact_record(
        self, reference: LedgerReference, context: ImpactContext, now: datetime
    ) -> ImpactEvidence:
        record = self._raw(reference)
        if (
            record is None
            or not isinstance(record.value, ImpactEvidence)
            or record.value.context != context
            or self._state(record, now) is not Status.VERIFIED
        ):
            raise EvidenceVerificationError("impact observation is unavailable or incomparable")
        return record.value


def _pending_occurrence(pending: PendingExposure) -> ExposureOccurrence:
    return ExposureOccurrence(
        kind=OccurrenceKind.CURRENT,
        scope=pending.scope,
        operation_id=pending.operation_id,
        event_id=pending.event_id,
        input_id=pending.input.input_id,
        analysis_id=pending.analysis.metadata.analysis_id if pending.analysis is not None else None,
    )


def _choose_status(
    states: Iterable[ClassificationEvidenceStatus],
    *,
    default: ClassificationEvidenceStatus,
) -> ClassificationEvidenceStatus:
    found = set(states)
    for status in (Status.VERIFIED, Status.REVOKED, Status.EXPIRED, Status.UNVERIFIED):
        if status in found:
            return status
    return default
