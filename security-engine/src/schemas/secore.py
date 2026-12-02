from datetime import datetime
from hashlib import sha256
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool, model_validator

from schemas.decisions import Grade

Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Name = Annotated[str, Field(min_length=1, max_length=512, pattern=r"\S")]
Risk = Literal["confirmed", "potential", "none_in_scope", "unevaluated"]
Recommendation = Literal["recommend", "no_uplift", "review_required"]


class NativeResult(BaseModel):
    """Read the policy-relevant fields of the authenticated team's native result."""

    model_config = ConfigDict(extra="ignore", frozen=True, hide_input_in_errors=True)


class Scope(NativeResult):
    organization_id: Name
    principal_id: Name
    session_id: Name
    recipient_scope_id: Name


class Route(NativeResult):
    identifier: Name
    version: Annotated[int, Field(strict=True, gt=0)]


class Boundary(NativeResult):
    scope: Scope
    route: Route


class Occurrence(NativeResult):
    kind: Literal["current", "confirmed"]
    scope: Scope
    input_id: UUID
    analysis_id: UUID | None
    operation_id: UUID
    event_id: UUID


class History(NativeResult):
    scope: Scope
    epoch: UUID
    version: Annotated[int, Field(strict=True, ge=0)]


class Binding(NativeResult):
    current: Occurrence
    current_digest: Digest
    boundary: Boundary
    history: History


class SourceSpan(NativeResult):
    input_id: UUID
    start: Annotated[int, Field(strict=True, ge=0)]
    end: Annotated[int, Field(strict=True, gt=0)]


class Evidence(NativeResult):
    kind: Literal["raw_pattern", "statement", "public_approval"]
    rule_id: Name
    grade: Grade
    source_spans: Annotated[tuple[SourceSpan, ...], Field(min_length=1)]


class ClassificationResult(NativeResult):
    input_id: UUID
    analysis_id: UUID
    policy_id: Name
    policy_version: Name
    analysis_status: Literal["success", "partial", "failed"]
    recommended_grade: Grade | None
    review_required: StrictBool
    reason_codes: Annotated[tuple[Name, ...], Field(min_length=1)]
    evidence: tuple[Evidence, ...]


class Target(NativeResult):
    linked_extent: dict | None = Field(default=None, repr=False)
    combined: dict | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def single_target(self) -> Self:
        if bool(self.linked_extent) == bool(self.combined):
            raise ValueError("expected exactly one recommendation target")
        return self


class Participant(NativeResult):
    occurrence: Occurrence


class ProofEvidence(NativeResult):
    participants: tuple[Participant, ...]
    output: dict


class Finding(NativeResult):
    target: Target
    condition: Literal["met", "not_met", "undetermined", "not_applicable"]
    risk: Risk
    recommendation: Recommendation
    recommended_grade: Grade | None = None
    proof_evidence: ProofEvidence | None = Field(default=None, repr=False)

    def confirms(self, target: Target, grade: Grade, current: Occurrence) -> bool:
        proof = self.proof_evidence
        return (
            self.target == target
            and self.risk == "confirmed"
            and self.condition == "met"
            and self.recommendation == "recommend"
            and self.recommended_grade == grade
            and proof is not None
            and any(participant.occurrence == current for participant in proof.participants)
            and (target.combined is None or target.combined == proof.output)
        )


class TargetRecommendation(NativeResult):
    target: Target
    status: Recommendation
    recommended_grade: Grade | None = None
    existing_output_grade: Grade | None = None


class Gap(NativeResult):
    required: StrictBool


class Clause(NativeResult):
    recommendation: Recommendation


class PolicyReference(NativeResult):
    ledger_id: UUID
    record_id: UUID
    domain: Literal["synthetic", "operational"]
    digest: Digest


class Asset(NativeResult):
    content_digest: Digest


class Extent(NativeResult):
    kind: Literal["whole", "claim", "field", "span"]
    asset: Asset
    content_digest: Digest
    field_path: tuple[Name, ...] = ()
    statement_id: UUID | None = None
    spans: tuple[SourceSpan, ...] = ()

    def covers_body(self, text_sha256: str, input_id: UUID, length: int) -> bool:
        if self.asset.content_digest != text_sha256 or self.content_digest != text_sha256:
            return False
        if self.kind == "whole":
            return not self.spans and not self.field_path and self.statement_id is None
        if self.kind != "span" or len(self.spans) != 1 or self.field_path or self.statement_id:
            return False
        span = self.spans[0]
        return span.input_id == input_id and span.start == 0 and span.end == length


class ExtentBinding(NativeResult):
    extent: Extent
    occurrence: Occurrence


class ClassificationCheck(NativeResult):
    binding: ExtentBinding
    status: Literal[
        "verified", "missing", "unverified", "out_of_scope", "expired", "revoked", "conflict"
    ]
    grade: Grade | None = None
    evidence: tuple[PolicyReference, ...] = ()


class RiskAssessmentResult(NativeResult):
    schema_version: Literal[1]
    assessment_id: UUID
    binding: Binding
    evaluated_at: AwareDatetime
    expires_at: AwareDatetime
    policy: PolicyReference | None
    coverage: Literal["complete", "partial", "failed"]
    gaps: tuple[Gap, ...]
    risk: Risk
    recommendations: tuple[TargetRecommendation, ...]
    findings: tuple[Finding, ...]
    clauses: tuple[Clause, ...]
    classifications: tuple[ClassificationCheck, ...]
    dependencies: tuple[PolicyReference, ...]

    def trust_error(self, now: datetime, allow_synthetic: bool) -> str | None:
        policy = self.policy
        if policy is None or not self.evaluated_at <= now < self.expires_at:
            return "risk_assessment_unverified"
        if policy.domain == "synthetic" and not allow_synthetic:
            return "synthetic_policy_disallowed"
        if self.coverage != "complete" or any(gap.required for gap in self.gaps):
            return "risk_assessment_unverified"
        refs = list(self.dependencies)
        for check in self.classifications:
            refs.extend(check.evidence)
        if any(ref.domain != policy.domain or ref.ledger_id != policy.ledger_id for ref in refs):
            return "risk_evidence_unverified"
        return None

    def current_grade(self, text_sha256: str, length: int) -> tuple[Grade | None, str | None]:
        current = self.binding.current
        whole_grades: set[Grade] = set()
        issue = None
        for check in self.classifications:
            occurrence = check.binding.occurrence
            if occurrence.kind == "confirmed":
                if occurrence.scope != current.scope:
                    issue = "risk_evidence_unverified"
                continue
            extent = check.binding.extent
            if (
                occurrence != current
                or check.status != "verified"
                or check.grade is None
                or not check.evidence
                or extent.asset.content_digest != text_sha256
                or any(
                    span.input_id != current.input_id or not 0 <= span.start < span.end <= length
                    for span in extent.spans
                )
            ):
                issue = "risk_evidence_unverified"
                continue
            if extent.covers_body(text_sha256, current.input_id, length):
                whole_grades.add(check.grade)
            elif extent.kind == "whole":
                issue = "risk_evidence_unverified"
            elif check.grade in ("S", "C"):
                issue = "current_extent_restricted"
        highest = next((grade for grade in ("C", "S", "O") if grade in whole_grades), None)
        return highest, issue

    def effective_grade(self, base: Grade) -> Grade | None:
        if self.risk in ("unevaluated", "potential") or any(
            clause.recommendation == "review_required" for clause in self.clauses
        ):
            return None

        grades = {base}
        issued = []
        for item in self.recommendations:
            if item.status == "no_uplift" and item.recommended_grade is None:
                if item.existing_output_grade in ("S", "C"):
                    return None
                continue
            if item.status != "recommend" or item.recommended_grade not in ("S", "C"):
                return None
            if not any(
                finding.confirms(item.target, item.recommended_grade, self.binding.current)
                for finding in self.findings
            ):
                return None
            issued.append(item)
            grades.add(item.recommended_grade)

        for finding in self.findings:
            if (
                finding.risk in ("potential", "unevaluated")
                or finding.recommendation == "review_required"
                or (finding.recommendation == "recommend" and finding.risk != "confirmed")
                or (finding.recommendation != "recommend" and finding.recommended_grade is not None)
            ):
                return None
            if finding.risk == "confirmed" and not any(
                item.target == finding.target
                and (
                    item.recommended_grade == "C"
                    or item.recommended_grade == finding.recommended_grade
                )
                for item in issued
            ):
                return None
        if any(clause.recommendation == "recommend" for clause in self.clauses) and not issued:
            return None
        if (self.risk == "confirmed") != bool(issued):
            return None
        return next(grade for grade in ("C", "S", "O") if grade in grades)


class SecoreBody(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    body_version: Literal[1, 2]
    prompt: Annotated[str, Field(min_length=1, repr=False)]
    text_sha256: Digest
    classification: ClassificationResult
    risk_assessment: RiskAssessmentResult
    mask_targets: tuple[str, ...] = Field(default=(), repr=False)

    @model_validator(mode="after")
    def bind_source(self) -> Self:
        classified = self.classification
        binding = self.risk_assessment.binding
        if (
            sha256(self.prompt.encode("utf-8")).hexdigest() != self.text_sha256
            or binding.current.kind != "current"
            or binding.current.input_id != classified.input_id
            or binding.current.analysis_id != classified.analysis_id
        ):
            raise ValueError("body and analysis identity do not match")
        grades = {item.grade for item in classified.evidence}
        highest = next((grade for grade in ("C", "S", "O") if grade in grades), None)
        if highest != classified.recommended_grade:
            raise ValueError("classification evidence and grade disagree")
        for item in classified.evidence:
            if (item.kind == "public_approval") != (item.grade == "O"):
                raise ValueError("invalid public approval evidence")
            if any(
                span.input_id != classified.input_id
                or not 0 <= span.start < span.end <= len(self.prompt)
                for span in item.source_spans
            ):
                raise ValueError("classification evidence does not bind to the supplied body")
        if highest == "O":
            if len(classified.evidence) != 1 or classified.reason_codes != (
                "explicit_public_approval",
            ):
                raise ValueError("invalid public approval")
            spans = classified.evidence[0].source_spans
            if len(spans) != 1 or spans[0].start != 0 or spans[0].end != len(self.prompt):
                raise ValueError("public approval does not cover the entire body")
        return self


class SecoreSubmission(BaseModel):
    """request_id and text_sha256 are attested by the authenticated secore sender."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    request_id: UUID
    destination_id: Name
    permissions: tuple[Name, ...] | None
    scope: Scope
    original: SecoreBody
    replacement: SecoreBody | None = None

    @model_validator(mode="after")
    def bind_submission(self) -> Self:
        for version, body in ((1, self.original), (2, self.replacement)):
            if body is None:
                continue
            bound = body.risk_assessment.binding
            if (
                body.body_version != version
                or bound.current.scope != self.scope
                or bound.boundary.scope != self.scope
                or bound.history.scope != self.scope
                or bound.boundary.route.identifier != self.destination_id
            ):
                raise ValueError("assessment does not match the request scope or body version")
        if self.replacement is not None:
            first, second = self.original, self.replacement
            if (
                first.classification.input_id == second.classification.input_id
                or first.classification.analysis_id == second.classification.analysis_id
                or first.risk_assessment.assessment_id == second.risk_assessment.assessment_id
            ):
                raise ValueError("replacement must have its own input, analysis and assessment")
        return self
