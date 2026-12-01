from __future__ import annotations

import json
from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256
from typing import Annotated, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, field_validator, model_validator

from security_engine.core.models.base import BaseSchema, NonBlankStr
from security_engine.core.models.context import SourceSpan
from security_engine.core.models.evidence import CoverageStatus, ScopeKey, SnapshotToken
from security_engine.core.models.identity import CrossInputEntityReference, EntityEvidenceKind

from .._inference_models import InferenceNovelty

Identifier = Annotated[NonBlankStr, Field(max_length=256)]
PositiveInt = Annotated[int, Field(gt=0)]
NonNegativeInt = Annotated[int, Field(ge=0)]
ContentDigest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


def text_digest(text: str) -> str:
    """Bind the exact, unnormalized UTF-8 bytes."""
    return sha256(text.encode("utf-8")).hexdigest()


def recipient_join_key(issuer: str, namespace: str, value: str) -> str:
    """Reference a visible copy of an exact issuer-scoped identifier."""
    encoded = json.dumps((issuer, namespace, value), ensure_ascii=False, separators=(",", ":"))
    return text_digest(f"n2sf-risk/v1/join-key:{encoded}")


class ValidityWindow(BaseSchema):
    starts_at: AwareDatetime
    ends_at: AwareDatetime

    @field_validator("starts_at", "ends_at")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        try:
            return value.astimezone(UTC)
        except OverflowError:
            raise ValueError("timestamp must be representable in UTC") from None

    @model_validator(mode="after")
    def _nonempty(self) -> Self:
        if self.starts_at >= self.ends_at:
            raise ValueError("validity requires a nonempty half-open interval")
        return self

    def contains(self, when: datetime) -> bool:
        return self.starts_at <= when < self.ends_at

    def covers(self, other: Self) -> bool:
        return self.starts_at <= other.starts_at and other.ends_at <= self.ends_at


class SecurityGrade(StrEnum):
    OPEN = "O"
    SENSITIVE = "S"
    CONFIDENTIAL = "C"


class OfficialProvision(StrEnum):
    CLASSIFICATION_C = "n2sf-1.0:table-2-8:C"
    CLASSIFICATION_S = "n2sf-1.0:table-2-8:S"
    CLASSIFICATION_O = "n2sf-1.0:table-2-8:O"
    HIGHER_GRADE_LINK = "basic-guideline-2026-05-01:39-2(4)(1)"
    SAME_GRADE_IMPACT = "basic-guideline-2026-05-01:39-2(4)(2)"


class OfficialBasisReference(BaseSchema):
    """Versioned reference to the official catalogs used by this phase."""

    provision: OfficialProvision

    @property
    def classification_grade(self) -> SecurityGrade | None:
        return {
            OfficialProvision.CLASSIFICATION_C: SecurityGrade.CONFIDENTIAL,
            OfficialProvision.CLASSIFICATION_S: SecurityGrade.SENSITIVE,
            OfficialProvision.CLASSIFICATION_O: SecurityGrade.OPEN,
        }.get(self.provision)


class VersionReference(BaseSchema):
    identifier: Identifier = Field(repr=False)
    version: PositiveInt


class BusinessFunction(BaseSchema):
    taxonomy: VersionReference = Field(repr=False)
    function_id: Identifier = Field(repr=False)


class PolicyScope(BaseSchema):
    institution_id: Identifier = Field(repr=False)
    business: BusinessFunction = Field(repr=False)
    recipient_scope_id: Identifier = Field(repr=False)
    route_id: Identifier = Field(repr=False)


class RecipientBoundary(BaseSchema):
    scope: ScopeKey = Field(repr=False)
    route: VersionReference = Field(repr=False)

    def policy_scope(self, business: BusinessFunction) -> PolicyScope:
        return PolicyScope(
            institution_id=self.scope.organization_id,
            business=business,
            recipient_scope_id=self.scope.recipient_scope_id,
            route_id=self.route.identifier,
        )


class ExtentKind(StrEnum):
    WHOLE = "whole"
    FIELD = "field"
    CLAIM = "claim"
    SPAN = "span"


class AssetReference(BaseSchema):
    asset: VersionReference = Field(repr=False)
    content_digest: ContentDigest = Field(repr=False)


class InformationExtent(BaseSchema):
    """Exact classification unit within a versioned asset."""

    asset: AssetReference = Field(repr=False)
    kind: ExtentKind
    content_digest: ContentDigest = Field(repr=False)
    field_path: tuple[Identifier, ...] = Field(default=(), repr=False)
    statement_id: UUID | None = Field(default=None, repr=False)
    spans: tuple[SourceSpan, ...] = Field(default=(), repr=False)

    @model_validator(mode="after")
    def _one_selector(self) -> Self:
        if self.kind is ExtentKind.WHOLE:
            valid = (
                not self.field_path
                and self.statement_id is None
                and not self.spans
                and self.content_digest == self.asset.content_digest
            )
        elif self.kind is ExtentKind.CLAIM:
            valid = not self.field_path and self.statement_id is not None and bool(self.spans)
        else:
            valid = (
                bool(self.field_path) == (self.kind is ExtentKind.FIELD)
                and self.statement_id is None
                and len(self.spans) == 1
            )
        if not valid or len(set(self.spans)) != len(self.spans):
            raise ValueError("invalid exact information selector")
        return self


class OccurrenceKind(StrEnum):
    CONFIRMED = "confirmed"
    CURRENT = "current"


class ExposureOccurrence(BaseSchema):
    kind: OccurrenceKind
    scope: ScopeKey = Field(repr=False)
    operation_id: UUID
    event_id: UUID
    input_id: UUID
    analysis_id: UUID | None = None

    @property
    def original_key(self) -> tuple[ScopeKey, UUID, UUID | None]:
        return self.scope, self.input_id, self.analysis_id


class ExtentBinding(BaseSchema):
    extent: InformationExtent = Field(repr=False)
    occurrence: ExposureOccurrence = Field(repr=False)

    @model_validator(mode="after")
    def _exact_input(self) -> Self:
        if any(span.input_id != self.occurrence.input_id for span in self.extent.spans):
            raise ValueError("selector must use coordinates from the referenced input")
        if self.extent.kind is ExtentKind.CLAIM and self.occurrence.analysis_id is None:
            raise ValueError("claim requires an exact analysis occurrence")
        return self

    @property
    def original_key(self) -> tuple[object, ...]:
        extent = self.extent
        occurrence = self.occurrence
        if extent.kind is ExtentKind.CLAIM:
            return (*occurrence.original_key, "claim", extent.statement_id)
        source = (occurrence.scope, extent.asset)
        if extent.kind is ExtentKind.WHOLE:
            return (*source, "whole")
        span = extent.spans[0]
        if span.start == 0 and extent.content_digest == extent.asset.content_digest:
            return (*source, "whole")
        return (*source, "coordinates", span.start, span.end)

    @property
    def substantive_key(self) -> tuple[object, ...]:
        """Ignore extraction and occurrence identifiers when counting information scopes."""
        extent = self.extent
        whole = extent.kind is ExtentKind.WHOLE or (
            len(extent.spans) == 1
            and extent.spans[0].start == 0
            and extent.content_digest == extent.asset.content_digest
        )
        return (
            self.occurrence.scope,
            extent.asset.content_digest,
            () if whole else tuple(sorted((span.start, span.end) for span in extent.spans)),
        )


class AuthorityRole(StrEnum):
    ISSUE_POLICY = "issue_policy"
    APPROVE_POLICY = "approve_policy"
    CLASSIFY = "classify"
    BIND_EXTENT = "bind_extent"
    MAP_ROUTE = "map_route"
    ATTEST_ACCESS = "attest_access"
    ATTEST_IMPACT = "attest_impact"


class AuthorityGrant(BaseSchema):
    grant_id: UUID
    issuer_id: Identifier = Field(repr=False)
    role: AuthorityRole
    scope: PolicyScope = Field(repr=False)
    validity: ValidityWindow
    may_delegate: bool = False
    parent_id: UUID | None = None
    asset: AssetReference | None = Field(default=None, repr=False)


class TrustDomain(StrEnum):
    SYNTHETIC = "synthetic"
    OPERATIONAL = "operational"


class LedgerReference(BaseSchema):
    ledger_id: UUID
    record_id: UUID
    domain: TrustDomain
    digest: ContentDigest = Field(repr=False)


class Issuance(BaseSchema):
    reference: LedgerReference
    grant_id: UUID
    issuer_id: Identifier = Field(repr=False)
    issued_at: AwareDatetime


class ClassificationBasis(BaseSchema):
    official: OfficialBasisReference
    institution_criterion: Identifier = Field(repr=False)
    decision_id: Identifier = Field(repr=False)


class ClassificationEvidence(BaseSchema):
    extent: InformationExtent = Field(repr=False)
    scope: PolicyScope = Field(repr=False)
    lineage_id: UUID
    revision: PositiveInt
    supersedes: LedgerReference | None = None
    grade: SecurityGrade
    basis: ClassificationBasis = Field(repr=False)
    classification_policy: VersionReference = Field(repr=False)
    validity: ValidityWindow
    occurrence: ExposureOccurrence | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _basis_and_revision(self) -> Self:
        if self.basis.official.classification_grade is not self.grade:
            raise ValueError("official basis must match the classification grade")
        if (self.revision == 1) != (self.supersedes is None):
            raise ValueError("a correction must reference the previous revision")
        if self.occurrence is not None:
            binding = ExtentBinding(extent=self.extent, occurrence=self.occurrence)
            if (
                binding.occurrence.scope.organization_id != self.scope.institution_id
                or binding.occurrence.scope.recipient_scope_id != self.scope.recipient_scope_id
            ):
                raise ValueError("occurrence classification requires the exact policy scope")
        return self


class ClassificationEvidenceStatus(StrEnum):
    VERIFIED = "verified"
    MISSING = "missing"
    UNVERIFIED = "unverified"
    OUT_OF_SCOPE = "out_of_scope"
    EXPIRED = "expired"
    REVOKED = "revoked"
    CONFLICT = "conflict"


class ClassificationCheck(BaseSchema):
    binding: ExtentBinding = Field(repr=False)
    status: ClassificationEvidenceStatus
    grade: SecurityGrade | None = None
    evidence: tuple[LedgerReference, ...] = ()

    @model_validator(mode="after")
    def _verified_grade(self) -> Self:
        if self.status is ClassificationEvidenceStatus.VERIFIED:
            if self.grade is None or not self.evidence:
                raise ValueError("verified classification requires a grade and its evidence")
        elif self.grade is not None:
            raise ValueError("only verified classification can report a grade")
        return self


class AccessKind(StrEnum):
    CONFIRMED_EXPOSURE = "confirmed_exposure"
    CURRENT_ASSUMPTION = "current_assumption"
    AUXILIARY = "auxiliary"
    JOIN_KEY = "join_key"
    RETENTION = "retention"
    ISOLATION = "isolation"


class AccessVisibility(StrEnum):
    AVAILABLE = "available"
    AUTHORITY_ONLY = "authority_only"
    EXCLUDED = "excluded"


class AccessStatus(StrEnum):
    VERIFIED = "verified"
    CONDITIONAL = "conditional"
    UNKNOWN = "unknown"
    EXCLUDED = "excluded"


class RecipientAccessEvidence(BaseSchema):
    business: BusinessFunction = Field(repr=False)
    boundary: RecipientBoundary = Field(repr=False)
    extent: InformationExtent = Field(repr=False)
    occurrence: ExposureOccurrence | None = Field(default=None, repr=False)
    kind: AccessKind
    visibility: AccessVisibility
    means: tuple[Identifier, ...] = Field(default=(), repr=False)
    source: Identifier = Field(repr=False)
    observed_at: AwareDatetime
    validity: ValidityWindow
    freshness_seconds: PositiveInt
    join_entity: CrossInputEntityReference | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _access_shape(self) -> Self:
        if self.occurrence is not None:
            if self.occurrence.scope != self.boundary.scope:
                raise ValueError("access occurrence must use the exact recipient scope")
            ExtentBinding(extent=self.extent, occurrence=self.occurrence)
        required = {
            AccessKind.CONFIRMED_EXPOSURE: OccurrenceKind.CONFIRMED,
            AccessKind.CURRENT_ASSUMPTION: OccurrenceKind.CURRENT,
            AccessKind.RETENTION: OccurrenceKind.CONFIRMED,
        }.get(self.kind)
        if required is not None and (
            self.occurrence is None or self.occurrence.kind is not required
        ):
            raise ValueError("access kind requires a matching exposure occurrence")
        if self.kind is AccessKind.ISOLATION and self.visibility is not AccessVisibility.EXCLUDED:
            raise ValueError("isolation is explicit exclusion")
        if len(set(self.means)) != len(self.means):
            raise ValueError("combination means must be unique")
        if self.visibility is not AccessVisibility.AVAILABLE and self.means:
            raise ValueError("combination means require recipient visibility")
        if self.join_entity is not None:
            occurrence, entity = self.occurrence, self.join_entity
            if (
                self.kind is not AccessKind.JOIN_KEY
                or occurrence is None
                or entity.scope != occurrence.scope
                or entity.operation_id != occurrence.operation_id
                or entity.input_id != occurrence.input_id
                or entity.analysis_id != occurrence.analysis_id
                or (entity.kind is EntityEvidenceKind.PENDING)
                != (occurrence.kind is OccurrenceKind.CURRENT)
            ):
                raise ValueError("join key requires an endpoint of the exact exposure occurrence")
        return self


class ImpactAxis(StrEnum):
    IMPORTANCE = "importance"
    BREACH_IMPACT = "breach_impact"


class ImpactBaseline(StrEnum):
    MAX_INDIVIDUAL = "max_individual"


class ImpactStandard(BaseSchema):
    comparator: VersionReference = Field(repr=False)
    unit_id: Identifier = Field(repr=False)
    threat_event: Identifier = Field(repr=False)
    axes: tuple[ImpactAxis, ...] = Field(min_length=1)
    baseline: ImpactBaseline = ImpactBaseline.MAX_INDIVIDUAL

    @model_validator(mode="after")
    def _unique_axes(self) -> Self:
        if len(set(self.axes)) != len(self.axes):
            raise ValueError("impact axes must be unique")
        return self


class ImpactContext(BaseSchema):
    business: BusinessFunction = Field(repr=False)
    boundary: RecipientBoundary = Field(repr=False)
    subject_id: Identifier = Field(repr=False)
    standard: ImpactStandard = Field(repr=False)
    assessed_at: AwareDatetime


class CombinationOutputReference(BaseSchema):
    output_id: UUID
    content_digest: ContentDigest = Field(repr=False)
    proof_root: NonNegativeInt
    proof_digest: ContentDigest | None = Field(default=None, repr=False)


class ImpactFactKind(StrEnum):
    ATTRIBUTE = "attribute"
    RELATION = "relation"
    ATTRIBUTION = "attribution"
    COVERAGE = "coverage"
    PRECISION = "precision"
    BUSINESS_EFFECT = "business_effect"


class ImpactFact(BaseSchema):
    axis: ImpactAxis
    kind: ImpactFactKind
    fact_id: Identifier = Field(repr=False)
    qualitative_value: Identifier = Field(repr=False)
    basis: Identifier = Field(repr=False)


class ImpactEvidence(BaseSchema):
    context: ImpactContext = Field(repr=False)
    individual: ExtentBinding | None = Field(default=None, repr=False)
    combined: CombinationOutputReference | None = Field(default=None, repr=False)
    facts: tuple[ImpactFact, ...] = Field(min_length=1, repr=False)
    validity: ValidityWindow

    @model_validator(mode="after")
    def _independent_basis(self) -> Self:
        if (self.individual is None) == (self.combined is None):
            raise ValueError("impact evidence requires one exact subject")
        if (
            self.individual is not None
            and self.individual.occurrence.scope != self.context.boundary.scope
        ):
            raise ValueError("individual impact must use the exact recipient scope")
        if any(fact.axis not in self.context.standard.axes for fact in self.facts):
            raise ValueError("impact facts must use the declared axes")
        keys = {(fact.axis, fact.kind, fact.fact_id) for fact in self.facts}
        if len(keys) != len(self.facts):
            raise ValueError("impact facts must use unique observation identities")
        if not self.validity.contains(self.context.assessed_at):
            raise ValueError("impact basis must cover the assessment instant")
        return self


class ImpactComparison(BaseSchema):
    """Comparison request. Axis stages and changes are outputs of the next phase."""

    context: ImpactContext = Field(repr=False)
    individuals: tuple[ExtentBinding, ...] = Field(min_length=2, repr=False)
    combined: CombinationOutputReference = Field(repr=False)
    before: tuple[LedgerReference, ...] = Field(min_length=1)
    after: tuple[LedgerReference, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _comparison_shape(self) -> Self:
        if len({item.original_key for item in self.individuals}) != len(self.individuals):
            raise ValueError("comparison requires distinct original information")
        if any(item.occurrence.scope != self.context.boundary.scope for item in self.individuals):
            raise ValueError("comparison requires the exact recipient scope")
        refs = (*self.before, *self.after)
        if len(set(refs)) != len(refs):
            raise ValueError("before and after require independent evidence")
        return self


class MandatoryCheck(StrEnum):
    ISSUANCE = "issuance"
    POLICY = "policy"
    SCOPE = "scope"
    HISTORY = "history"
    IDENTITY = "identity"
    VISIBILITY = "visibility"
    COUNTEREVIDENCE = "counterevidence"
    TIME = "time"
    CLASSIFICATION = "classification"
    IMPACT = "impact"


class OptionalCheck(StrEnum):
    SEMANTIC_DISCOVERY = "semantic_discovery"
    METRICS = "metrics"


class RecommendationTargetKind(StrEnum):
    LINKED_EXTENT = "linked_extent"
    COMBINATION_OUTPUT = "combination_output"


class RecommendationSynthesis(StrEnum):
    EXACT_TARGET_HIGHEST_GRADE = "exact_target_highest_grade"


class InstitutionCriterion(BaseSchema):
    criterion_id: Identifier = Field(repr=False)
    official: OfficialBasisReference

    @model_validator(mode="after")
    def _classification_only(self) -> Self:
        if self.official.classification_grade is None:
            raise ValueError("criterion needs an official grade basis")
        return self


class ProofRuleReference(BaseSchema):
    registry_version: Identifier
    rule_id: Identifier
    rule_version: Identifier


class PolicyRule(BaseSchema):
    rule: VersionReference = Field(repr=False)
    reason: OfficialBasisReference
    protected_subject: Identifier = Field(repr=False)
    proof: ProofRuleReference = Field(repr=False)
    anchor_grade: SecurityGrade
    access_kinds: tuple[AccessKind, ...] = Field(min_length=1)
    priority: NonNegativeInt
    target: RecommendationTargetKind
    comparison: ImpactStandard | None = Field(default=None, repr=False)
    target_grade: SecurityGrade | None = None
    target_criterion: Identifier | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _separate_grounds(self) -> Self:
        if self.reason.provision is OfficialProvision.HIGHER_GRADE_LINK:
            if self.target is not RecommendationTargetKind.LINKED_EXTENT or self.comparison:
                raise ValueError("higher-grade link requires a linked information target")
        elif self.reason.provision is OfficialProvision.SAME_GRADE_IMPACT:
            if (
                self.target is not RecommendationTargetKind.COMBINATION_OUTPUT
                or not self.comparison
            ):
                raise ValueError("same-grade impact requires a comparison and combination output")
        else:
            raise ValueError("policy rule must use one statutory uplift ground")
        if self.anchor_grade is SecurityGrade.CONFIDENTIAL:
            raise ValueError("uplift grounds only apply to O and S anchors")
        if (self.target_grade is None) != (self.target_criterion is None):
            raise ValueError("mapping must specify the target grade and criterion together")
        if self.target_grade is SecurityGrade.OPEN or self.target_grade is self.anchor_grade:
            raise ValueError("mapping must recommend a higher grade")
        if len(set(self.access_kinds)) != len(self.access_kinds):
            raise ValueError("access kinds must be unique")
        return self


class PolicyLimits(BaseSchema):
    max_proof_alternatives: PositiveInt
    max_work_items: PositiveInt
    result_lifetime_seconds: PositiveInt
    max_lookup_operations: PositiveInt = 2000
    max_duration_ms: PositiveInt = 2000


class InstitutionPolicySnapshot(BaseSchema):
    policy: VersionReference = Field(repr=False)
    schema_version: Annotated[int, Field(ge=1, le=1)] = 1
    scope: PolicyScope = Field(repr=False)
    validity: ValidityWindow
    classification_policies: tuple[VersionReference, ...] = Field(min_length=1, repr=False)
    criteria: tuple[InstitutionCriterion, ...] = Field(min_length=1, repr=False)
    rules: tuple[PolicyRule, ...] = Field(min_length=1, repr=False)
    required_checks: tuple[MandatoryCheck, ...] = tuple(MandatoryCheck)
    optional_checks: tuple[OptionalCheck, ...] = ()
    required_additional_checks: tuple[OptionalCheck, ...] = ()
    independent_retry_checks: tuple[MandatoryCheck, ...] = ()
    observation_seconds: PositiveInt
    retention_seconds: PositiveInt
    limits: PolicyLimits
    synthesis: RecommendationSynthesis

    @model_validator(mode="after")
    def _policy_rules(self) -> Self:
        if set(self.required_checks) != set(MandatoryCheck):
            raise ValueError("policy must retain the minimum mandatory checks")
        for items in (
            self.required_checks,
            self.optional_checks,
            self.required_additional_checks,
            self.independent_retry_checks,
            self.classification_policies,
        ):
            if len(set(items)) != len(items):
                raise ValueError("policy entries must be unique")
        if set(self.optional_checks) & set(self.required_additional_checks):
            raise ValueError("checks cannot be both optional and mandatory")
        if len({rule.rule.identifier for rule in self.rules}) != len(self.rules):
            raise ValueError("rule identifiers must be unique")
        criteria = {criterion.criterion_id: criterion for criterion in self.criteria}
        if len(criteria) != len(self.criteria):
            raise ValueError("institution criteria must be unique")
        priorities = set()
        for rule in self.rules:
            key = (
                rule.reason,
                rule.protected_subject,
                rule.proof,
                rule.anchor_grade,
                rule.priority,
            )
            if key in priorities:
                raise ValueError("overlapping rules require distinct priorities")
            priorities.add(key)
            if rule.target_criterion is not None:
                criterion = criteria.get(rule.target_criterion)
                if (
                    criterion is None
                    or criterion.official.classification_grade is not rule.target_grade
                ):
                    raise ValueError("target criterion must support the mapped grade")
        return self


class AssessmentBinding(BaseSchema):
    business: BusinessFunction = Field(repr=False)
    boundary: RecipientBoundary = Field(repr=False)
    current: ExposureOccurrence = Field(repr=False)
    current_digest: ContentDigest = Field(repr=False)
    history: SnapshotToken = Field(repr=False)

    @model_validator(mode="after")
    def _same_scope(self) -> Self:
        if (
            self.current.kind is not OccurrenceKind.CURRENT
            or self.current.scope != self.boundary.scope
            or self.history.scope != self.boundary.scope
        ):
            raise ValueError(
                "assessment requires one current attempt in the trusted recipient scope"
            )
        return self


class InferenceVerification(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    REJECTED = "rejected"
    UNEVALUATED = "unevaluated"


class ClauseCondition(StrEnum):
    MET = "met"
    NOT_MET = "not_met"
    UNDETERMINED = "undetermined"
    NOT_APPLICABLE = "not_applicable"


class RiskStatus(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    NONE_IN_SCOPE = "none_in_scope"
    UNEVALUATED = "unevaluated"


class ExposureStatus(StrEnum):
    OBSERVED = "observed"
    EXPECTED = "expected"
    UNCERTAIN = "uncertain"
    EXCLUDED = "excluded"


class ImpactChange(StrEnum):
    INCREASED = "increased"
    UNCHANGED = "unchanged"
    DECREASED = "decreased"
    UNDETERMINED = "undetermined"


class ImpactAxisResult(BaseSchema):
    axis: ImpactAxis
    baseline: NonNegativeInt | None = None
    after: NonNegativeInt | None = None
    change: ImpactChange


class RecommendationStatus(StrEnum):
    RECOMMEND = "recommend"
    NO_UPLIFT = "no_uplift"
    REVIEW_REQUIRED = "review_required"


class CheckStatus(StrEnum):
    PARTIAL = "partial"
    FAILED = "failed"


class InspectionGap(BaseSchema):
    gap_id: UUID
    check: MandatoryCheck | OptionalCheck
    policy: LedgerReference | None = None
    extent: InformationExtent | None = Field(default=None, repr=False)
    required: bool
    status: CheckStatus
    reason: Identifier = Field(repr=False)
    resolution: Identifier | None = Field(default=None, repr=False)
    target: RecommendationTarget | None = Field(default=None, repr=False)
    reason_provision: OfficialProvision | None = None

    @model_validator(mode="after")
    def _minimum_requirement(self) -> Self:
        if isinstance(self.check, MandatoryCheck) and not self.required:
            raise ValueError("mandatory check must be recorded as required")
        return self


class RecommendationTarget(BaseSchema):
    linked_extent: ExtentBinding | None = Field(default=None, repr=False)
    combined: CombinationOutputReference | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _one_target(self) -> Self:
        if (self.linked_extent is None) == (self.combined is None):
            raise ValueError("recommendation needs one exact target")
        return self


class TargetCriterionPurpose(StrEnum):
    QUALIFICATION = "qualification"
    EXISTING_CLASSIFICATION = "existing_classification"


class TargetCriterionEvidence(BaseSchema):
    """Authority-attested application of an official criterion to one exact proof target."""

    scope: PolicyScope = Field(repr=False)
    policy: LedgerReference
    target: RecommendationTarget = Field(repr=False)
    proof: CombinationOutputReference = Field(repr=False)
    purpose: TargetCriterionPurpose
    basis: ClassificationBasis = Field(repr=False)
    validity: ValidityWindow
    classification_policy: VersionReference | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _exact_proof_and_grade(self) -> Self:
        if self.proof.proof_digest is None or self.basis.official.classification_grade is None:
            raise ValueError("target criterion requires an exact proof and official grade basis")
        if self.target.combined is not None and self.target.combined != self.proof:
            raise ValueError("criterion targets another proof output")
        if self.purpose is TargetCriterionPurpose.EXISTING_CLASSIFICATION:
            if self.target.combined is None or self.classification_policy is None:
                raise ValueError("existing output grade requires a classification policy")
        elif self.classification_policy is not None:
            raise ValueError("criterion qualification cannot declare an existing classification")
        return self


class ProofAssessmentEvidence(BaseSchema):
    output: CombinationOutputReference = Field(repr=False)
    proof: ProofRuleReference = Field(repr=False)
    participants: tuple[ExtentBinding, ...] = Field(repr=False)
    classifications: tuple[LedgerReference, ...] = ()
    extent_attestations: tuple[LedgerReference, ...] = ()
    access: tuple[LedgerReference, ...] = ()
    impact: tuple[LedgerReference, ...] = ()
    target_criterion: tuple[LedgerReference, ...] = ()
    validity: ValidityWindow | None = Field(default=None, repr=False)
    identity_assertions: tuple[UUID, ...] = Field(default=(), repr=False)
    counterevidence: tuple[tuple[ExposureOccurrence, UUID], ...] = Field(default=(), repr=False)
    sources: tuple[tuple[ExposureOccurrence, UUID], ...] = Field(default=(), repr=False)


class RiskFinding(BaseSchema):
    reason: OfficialBasisReference
    condition: ClauseCondition
    target: RecommendationTarget = Field(repr=False)
    higher_grade_extent: ExtentBinding | None = Field(default=None, repr=False)
    alternatives: tuple[tuple[LedgerReference, ...], ...] = ()
    recommendation: RecommendationStatus
    recommended_grade: SecurityGrade | None = None
    risk: RiskStatus
    inference: InferenceVerification
    inference_novelty: InferenceNovelty
    recipient_novelty: InferenceNovelty
    access: AccessStatus
    policy_rule: VersionReference | None = Field(default=None, repr=False)
    original_grade: SecurityGrade | None = None
    existing_output_grade: SecurityGrade | None = None
    exposure: ExposureStatus = ExposureStatus.UNCERTAIN
    impact_axes: tuple[ImpactAxisResult, ...] = ()
    proof_evidence: ProofAssessmentEvidence | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _independent_status(self) -> Self:
        if self.reason.provision is OfficialProvision.HIGHER_GRADE_LINK:
            if self.target.linked_extent is None:
                raise ValueError(
                    "the higher-grade link needs a linked extent as recommendation target"
                )
            if self.condition is ClauseCondition.MET and (
                self.higher_grade_extent is None
                or self.higher_grade_extent.original_key == self.target.linked_extent.original_key
            ):
                raise ValueError("a met higher-grade link needs a distinct higher-grade extent")
        elif self.reason.provision is OfficialProvision.SAME_GRADE_IMPACT:
            if self.target.combined is None or self.higher_grade_extent is not None:
                raise ValueError("the same-grade reason needs a distinct combination output")
        else:
            raise ValueError("finding must use one statutory uplift ground")
        if self.recommendation is RecommendationStatus.RECOMMEND:
            if self.condition is not ClauseCondition.MET:
                raise ValueError("an uplift recommendation requires a met statutory condition")
            if self.recommended_grade not in (SecurityGrade.SENSITIVE, SecurityGrade.CONFIDENTIAL):
                raise ValueError("recommendation must identify the recommended higher grade")
        elif self.recommended_grade is not None:
            raise ValueError("recommended grade requires an issued recommendation")
        return self


class ClauseAssessment(BaseSchema):
    reason: OfficialBasisReference
    condition: ClauseCondition
    recommendation: RecommendationStatus


class TargetRecommendation(BaseSchema):
    target: RecommendationTarget = Field(repr=False)
    status: RecommendationStatus
    original_grade: SecurityGrade | None = None
    existing_output_grade: SecurityGrade | None = None
    recommended_grade: SecurityGrade | None = None
    reasons: tuple[OfficialBasisReference, ...] = ()
    policy_rules: tuple[VersionReference, ...] = Field(default=(), repr=False)


class RiskCosts(BaseSchema):
    visited_proofs: NonNegativeInt = 0
    work_items: NonNegativeInt = 0
    model_calls: NonNegativeInt = 0
    lookup_operations: NonNegativeInt = 0
    elapsed_seconds: Annotated[float, Field(ge=0)] = 0


class RiskAssessmentResult(BaseSchema):
    assessment_id: UUID
    schema_version: Annotated[int, Field(ge=1, le=1)] = 1
    binding: AssessmentBinding = Field(repr=False)
    policy: LedgerReference | None
    evaluated_at: AwareDatetime
    expires_at: AwareDatetime
    classifications: tuple[ClassificationCheck, ...] = Field(default=(), repr=False)
    findings: tuple[RiskFinding, ...] = Field(default=(), repr=False)
    coverage: CoverageStatus
    gaps: tuple[InspectionGap, ...] = Field(default=(), repr=False)
    dependencies: tuple[LedgerReference, ...] = ()
    costs: RiskCosts = RiskCosts()
    clauses: tuple[ClauseAssessment, ...] = ()
    recommendations: tuple[TargetRecommendation, ...] = Field(default=(), repr=False)
    risk: RiskStatus = RiskStatus.UNEVALUATED
    rejected_proofs: tuple[ProofAssessmentEvidence, ...] = Field(default=(), repr=False)

    @model_validator(mode="after")
    def _result_window(self) -> Self:
        if self.evaluated_at >= self.expires_at:
            raise ValueError("result expiry must follow evaluation")
        if self.coverage is CoverageStatus.COMPLETE and (
            self.policy is None or any(gap.required for gap in self.gaps)
        ):
            raise ValueError("complete coverage requires policy and completed mandatory checks")
        return self
