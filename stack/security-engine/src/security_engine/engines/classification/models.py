from enum import StrEnum
from ipaddress import IPv4Address
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, StringConstraints, field_validator, model_validator
from security_engine.core.models import AnalysisStatus, BaseSchema, SourceSpan
from security_engine.core.models.base import NonBlankStr, Utf8Str

from .general import GeneralQueryCategory

PolicyIdentifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")]


class SecurityGrade(StrEnum):
    C = "C"
    S = "S"
    O = "O"  # noqa: E741 - N2SF public grade.


ProtectiveGrade = Literal[SecurityGrade.C, SecurityGrade.S]


class ClassificationStatus(StrEnum):
    CLASSIFIED = "CLASSIFIED"
    GENERAL = "GENERAL"
    UNRESOLVED = "UNRESOLVED"


class RawDetector(StrEnum):
    BEARER_AUTHORIZATION_HEADER = "bearer_authorization_header"
    PRIVATE_KEY_HEADER = "private_key_header"
    REGISTERED_EMPLOYEE_SALARY = "registered_employee_salary"
    REGISTERED_IPV4 = "registered_ipv4"
    UNIVERSITY_RESIDENT_ID = "university_resident_id"
    UNIVERSITY_PERSONAL_ACCOUNT = "university_personal_account"
    UNIVERSITY_STUDENT_ID = "university_student_id"
    UNIVERSITY_BIRTH_DATE = "university_birth_date"
    UNIVERSITY_MOBILE = "university_mobile"
    UNIVERSITY_PERSONAL_EMAIL = "university_personal_email"
    UNIVERSITY_GPA = "university_gpa"
    UNIVERSITY_SCHOLARSHIP_AMOUNT = "university_scholarship_amount"
    UNIVERSITY_SCHOLARSHIP_STATUS = "university_scholarship_status"
    UNIVERSITY_EXAM_SCORE = "university_exam_score"
    UNIVERSITY_HOUSEHOLD_INCOME = "university_household_income"
    UNIVERSITY_CREDENTIAL_VALUE = "university_credential_value"
    UNIVERSITY_FOREIGN_IDENTIFIER = "university_foreign_identifier"
    UNIVERSITY_APPLICANT_NUMBER = "university_applicant_number"
    UNIVERSITY_HEALTH = "university_health"
    UNIVERSITY_LOAN_BALANCE = "university_loan_balance"
    UNIVERSITY_NORTH_KOREAN_DEFECTOR = "university_north_korean_defector"
    UNIVERSITY_DEPARTMENT_YEAR = "university_department_year"
    UNIVERSITY_HOME_ADDRESS = "university_home_address"
    UNIVERSITY_ENROLLMENT_STATUS = "university_enrollment_status"
    UNIVERSITY_WORK_STUDY = "university_work_study"
    UNIVERSITY_ATTENDANCE = "university_attendance"
    UNIVERSITY_SUBMISSION = "university_submission"
    UNIVERSITY_COUNSELING = "university_counseling"
    UNIVERSITY_STUDENT_DISCIPLINE = "university_student_discipline"
    UNIVERSITY_ADMISSION_RESULT = "university_admission_result"
    UNIVERSITY_STAFF_SALARY = "university_staff_salary"
    UNIVERSITY_STAFF_DISCIPLINE = "university_staff_discipline"
    UNIVERSITY_RECRUITMENT_RESULT = "university_recruitment_result"
    UNIVERSITY_TUITION_PAYMENT = "university_tuition_payment"
    UNIVERSITY_DORMITORY = "university_dormitory"


class ClassificationReason(StrEnum):
    PROTECTIVE_RULE_MATCH = "protective_rule_match"
    EXPLICIT_PUBLIC_APPROVAL = "explicit_public_approval"
    ANALYSIS_INCOMPLETE = "analysis_incomplete"
    POLICY_SCOPE_MISMATCH = "policy_scope_mismatch"
    NO_MATCH = "no_match"
    GENERAL_QUERY_CONFIRMED = "general_query_confirmed"


class EvidenceKind(StrEnum):
    STATEMENT = "statement"
    RAW_PATTERN = "raw_pattern"
    PUBLIC_APPROVAL = "public_approval"


class StatementRule(BaseSchema):
    rule_id: PolicyIdentifier
    grade: ProtectiveGrade
    predicate: NonBlankStr
    subject_type: NonBlankStr | None = None
    subject_names: tuple[NonBlankStr, ...] = Field(
        default=(), repr=False, exclude_if=lambda names: not names
    )

    @model_validator(mode="after")
    def _validate_subject_names(self) -> Self:
        if self.subject_names and self.subject_type is None:
            raise ValueError("subject_names requires a subject_type")
        if len(set(self.subject_names)) != len(self.subject_names):
            raise ValueError("subject_names must be unique")
        return self


class RawPatternRule(BaseSchema):
    rule_id: PolicyIdentifier
    grade: ProtectiveGrade
    detector: RawDetector
    registered_ipv4: tuple[NonBlankStr, ...] = Field(
        default=(), repr=False, exclude_if=lambda values: not values
    )
    registered_employee_names: tuple[NonBlankStr, ...] = Field(
        default=(), repr=False, exclude_if=lambda values: not values
    )

    @model_validator(mode="after")
    def _validate_registered_ipv4(self) -> Self:
        if (self.detector is RawDetector.REGISTERED_IPV4) != bool(self.registered_ipv4):
            raise ValueError("registered IPv4 addresses are required only for registered_ipv4")
        try:
            addresses = {IPv4Address(value) for value in self.registered_ipv4}
        except ValueError:
            raise ValueError("registered_ipv4 must contain valid IPv4 addresses") from None
        if len(addresses) != len(self.registered_ipv4):
            raise ValueError("registered IPv4 addresses must be unique")
        return self

    @model_validator(mode="after")
    def _validate_registered_employee_names(self) -> Self:
        names = self.registered_employee_names
        if (self.detector is RawDetector.REGISTERED_EMPLOYEE_SALARY) != bool(names):
            raise ValueError("registered employee names are required only for employee salary")
        if any(not name.isprintable() or name != name.strip() for name in names):
            raise ValueError("registered employee names must be printable and trimmed")
        if len(set(names)) != len(names):
            raise ValueError("registered employee names must be unique")
        return self


class PublicApproval(BaseSchema):
    rule_id: PolicyIdentifier
    text: Utf8Str = Field(repr=False)

    @field_validator("text")
    @classmethod
    def _require_nonblank_text(cls, text: str) -> str:
        if not text.strip():
            raise ValueError("public approval text must not be blank")
        return text


class SyntheticPublicTypeRule(BaseSchema):
    """Explicit category approval for isolated synthetic data, never real-world O authority."""

    rule_id: PolicyIdentifier
    category: Literal["operation", "schedule", "compound"]


class GeneralQueryRule(BaseSchema):
    """Opt-in bounded query grammar, not an O approval or security grade."""

    rule_id: PolicyIdentifier
    category: GeneralQueryCategory


class ClassificationPolicy(BaseSchema):
    policy_id: PolicyIdentifier
    version: PolicyIdentifier
    organization_id: NonBlankStr = Field(repr=False)
    statement_rules: tuple[StatementRule, ...] = ()
    raw_rules: tuple[RawPatternRule, ...] = ()
    public_approvals: tuple[PublicApproval, ...] = ()
    synthetic_public_types: tuple[SyntheticPublicTypeRule, ...] = Field(
        default=(), exclude_if=lambda rules: not rules
    )

    general_query_rules: tuple[GeneralQueryRule, ...] = Field(
        default=(), exclude_if=lambda rules: not rules
    )

    @model_validator(mode="after")
    def _validate_rules(self) -> Self:
        if self.synthetic_public_types and self.organization_id != "synthetic-local":
            raise ValueError("category approval is restricted to synthetic-local")
        if len({r.category for r in self.synthetic_public_types}) != len(
            self.synthetic_public_types
        ):
            raise ValueError("synthetic public categories must be unique")
        if len({r.category for r in self.general_query_rules}) != len(self.general_query_rules):
            raise ValueError("general query categories must be unique")
        rules = (
            *self.statement_rules,
            *self.raw_rules,
            *self.public_approvals,
            *self.synthetic_public_types,
            *self.general_query_rules,
        )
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


class GeneralQueryEvidence(BaseSchema):
    """Positive whole-input proof; no C/S/O grade is attached."""

    rule_id: PolicyIdentifier
    category: GeneralQueryCategory
    source_span: SourceSpan


def _default_classification_status(data: dict[str, object]) -> ClassificationStatus:
    # Legacy records omit the status. Derive it from the already validated grade
    # rather than intercepting JSON as a Python dict (strict tuple validation).
    return (
        ClassificationStatus.CLASSIFIED
        if data["recommended_grade"] is not None
        else ClassificationStatus.UNRESOLVED
    )


class ClassificationResult(BaseSchema):
    input_id: UUID
    analysis_id: UUID
    policy_id: PolicyIdentifier
    policy_version: PolicyIdentifier
    analysis_status: AnalysisStatus
    recommended_grade: SecurityGrade | None
    classification_status: ClassificationStatus = Field(
        default_factory=_default_classification_status
    )
    review_required: bool
    reason_codes: Annotated[tuple[ClassificationReason, ...], Field(min_length=1)]
    evidence: tuple[ClassificationEvidence, ...] = ()
    general_evidence: GeneralQueryEvidence | None = Field(
        default=None, exclude_if=lambda proof: proof is None
    )

    @model_validator(mode="after")
    def _validate_result(self) -> Self:
        complete = self.analysis_status is AnalysisStatus.SUCCESS
        general = self.classification_status is ClassificationStatus.GENERAL
        if general:
            proof = self.general_evidence
            if (
                not complete
                or self.review_required
                or self.recommended_grade is not None
                or self.evidence
                or proof is None
                or proof.source_span.input_id != self.input_id
                or proof.source_span.start != 0
                or self.reason_codes != (ClassificationReason.GENERAL_QUERY_CONFIRMED,)
            ):
                raise ValueError("GENERAL requires complete positive and grade-free evidence")
        elif (
            self.general_evidence is not None
            or ClassificationReason.GENERAL_QUERY_CONFIRMED in self.reason_codes
            or (self.classification_status is ClassificationStatus.CLASSIFIED)
            != (self.recommended_grade is not None)
            or ((not complete or self.recommended_grade is None) and not self.review_required)
        ):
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
