from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, StringConstraints, field_validator, model_validator

from security_engine.core.models import AnalysisStatus, BaseSchema, SourceSpan
from security_engine.core.models.base import NonBlankStr, Utf8Str

PolicyIdentifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")]


class SecurityGrade(StrEnum):
    C = "C"
    S = "S"
    O = "O"  # noqa: E741 - N2SF public grade.


ProtectiveGrade = Literal[SecurityGrade.C, SecurityGrade.S]


class RawDetector(StrEnum):
    PRIVATE_KEY_HEADER = "private_key_header"


class ClassificationReason(StrEnum):
    PROTECTIVE_RULE_MATCH = "protective_rule_match"
    EXPLICIT_PUBLIC_APPROVAL = "explicit_public_approval"
    ANALYSIS_INCOMPLETE = "analysis_incomplete"
    POLICY_SCOPE_MISMATCH = "policy_scope_mismatch"
    NO_MATCH = "no_match"


class EvidenceKind(StrEnum):
    STATEMENT = "statement"
    RAW_PATTERN = "raw_pattern"
    PUBLIC_APPROVAL = "public_approval"


class StatementRule(BaseSchema):
    rule_id: PolicyIdentifier
    grade: ProtectiveGrade
    predicate: NonBlankStr
    subject_type: NonBlankStr | None = None


class RawPatternRule(BaseSchema):
    rule_id: PolicyIdentifier
    grade: ProtectiveGrade
    detector: RawDetector


class PublicApproval(BaseSchema):
    rule_id: PolicyIdentifier
    text: Utf8Str = Field(repr=False)

    @field_validator("text")
    @classmethod
    def _require_nonblank_text(cls, text: str) -> str:
        if not text.strip():
            raise ValueError("public approval text must not be blank")
        return text


class ClassificationPolicy(BaseSchema):
    policy_id: PolicyIdentifier
    version: PolicyIdentifier
    organization_id: NonBlankStr = Field(repr=False)
    statement_rules: tuple[StatementRule, ...] = ()
    raw_rules: tuple[RawPatternRule, ...] = ()
    public_approvals: tuple[PublicApproval, ...] = ()

    @model_validator(mode="after")
    def _validate_rules(self) -> Self:
        rules = (*self.statement_rules, *self.raw_rules, *self.public_approvals)
        if len({rule.rule_id for rule in rules}) != len(rules):
            raise ValueError("classification rule IDs must be unique")
        selectors = {(rule.predicate, rule.subject_type) for rule in self.statement_rules}
        if len(selectors) != len(self.statement_rules):
            raise ValueError("statement rule selectors must be unique")
        if len({rule.detector for rule in self.raw_rules}) != len(self.raw_rules):
            raise ValueError("raw pattern detectors must be unique")
        if len({rule.text for rule in self.public_approvals}) != len(self.public_approvals):
            raise ValueError("public approval texts must be unique")
        return self


class ClassificationEvidence(BaseSchema):
    kind: EvidenceKind
    rule_id: PolicyIdentifier
    grade: SecurityGrade
    source_spans: Annotated[tuple[SourceSpan, ...], Field(min_length=1)]
    statement_id: UUID | None = None

    @model_validator(mode="after")
    def _validate_kind(self) -> Self:
        if (self.kind is EvidenceKind.STATEMENT) != (self.statement_id is not None):
            raise ValueError("statement IDs must appear only in statement evidence")
        if (self.kind is EvidenceKind.PUBLIC_APPROVAL) != (self.grade is SecurityGrade.O):
            raise ValueError("public approval evidence must have grade O and vice versa")
        return self


def _highest_grade(evidence: tuple[ClassificationEvidence, ...]) -> SecurityGrade | None:
    grades = {item.grade for item in evidence}
    return next(
        (grade for grade in (SecurityGrade.C, SecurityGrade.S, SecurityGrade.O) if grade in grades),
        None,
    )


class ClassificationResult(BaseSchema):
    input_id: UUID
    analysis_id: UUID
    policy_id: PolicyIdentifier
    policy_version: PolicyIdentifier
    analysis_status: AnalysisStatus
    recommended_grade: SecurityGrade | None
    review_required: bool
    reason_codes: Annotated[tuple[ClassificationReason, ...], Field(min_length=1)]
    evidence: tuple[ClassificationEvidence, ...] = ()

    @model_validator(mode="after")
    def _validate_result(self) -> Self:
        complete = self.analysis_status is AnalysisStatus.SUCCESS
        if (not complete or self.recommended_grade is None) and not self.review_required:
            raise ValueError("incomplete or unresolved classification requires review")
        if any(
            span.input_id != self.input_id for item in self.evidence for span in item.source_spans
        ):
            raise ValueError("classification evidence must refer to the classified input")
        if self.recommended_grade != _highest_grade(self.evidence):
            raise ValueError("recommended grade must match the highest evidence grade")
        has_public_approval = any(
            item.kind is EvidenceKind.PUBLIC_APPROVAL for item in self.evidence
        )
        if has_public_approval and (not complete or len(self.evidence) != 1):
            raise ValueError(
                "public approval requires complete analysis and exactly one evidence item"
            )
        return self
