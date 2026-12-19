"""University classification criteria contract (not an extraction or flow-control engine).

A caller must supply *independently verified* evidence facts bound to its input.
These functions assess one recognized asset or general-query category; they never
certify raw text, infer facts from history, grant access, or authorize transmission.
"""

from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, StringConstraints, model_validator

from security_engine.core.models import BaseSchema
from security_engine.core.models.base import NonBlankStr

from .models import ClassificationPolicy, ClassificationStatus, SecurityGrade

Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")]
GradeProfile = Literal["baseline", "team_draft"]


class RuntimeBinding(BaseSchema):
    kind: Literal["policy_only", "raw_pattern", "exact_public_approval"]
    rule_id: Identifier | None = None

    @model_validator(mode="after")
    def _validate_binding(self) -> Self:
        if (self.kind == "policy_only") != (self.rule_id is None):
            raise ValueError("only implemented pilot bindings may have a rule ID")
        return self


class AssetCriterion(BaseSchema):
    asset_id: Identifier
    domain: Identifier
    name_ko: NonBlankStr
    origin: Literal["team_original_30", "extension_proposal"]
    source_no: Annotated[int, Field(ge=1, le=30)] | None = None
    baseline_grade: SecurityGrade
    team_draft_grade: SecurityGrade
    candidate_reason: NonBlankStr | None = None
    required_facts: tuple[Identifier, ...]
    criterion_ko: NonBlankStr
    exclusion_ko: NonBlankStr
    positive_case_ko: NonBlankStr
    contrast_case_ko: NonBlankStr
    runtime: RuntimeBinding
    additional_runtime_bindings: tuple[RuntimeBinding, ...] = Field(
        default=(), exclude_if=lambda bindings: not bindings
    )

    @property
    def runtime_bindings(self) -> tuple[RuntimeBinding, ...]:
        return (self.runtime, *self.additional_runtime_bindings)

    @model_validator(mode="after")
    def _validate_asset(self) -> Self:
        if (self.origin == "team_original_30") != (self.source_no is not None):
            raise ValueError("only original assets carry the team table row number")
        elevated = self.baseline_grade != self.team_draft_grade
        if elevated and (self.baseline_grade, self.team_draft_grade) != (
            SecurityGrade.S,
            SecurityGrade.C,
        ):
            raise ValueError("only explicit S-to-C synthetic candidates may differ")
        if elevated != (self.candidate_reason is not None):
            raise ValueError("an elevation must have a documented candidate reason")
        if self.additional_runtime_bindings and (
            self.runtime.kind == "policy_only"
            or any(binding.kind == "policy_only" for binding in self.additional_runtime_bindings)
        ):
            raise ValueError("additional bindings require implemented rules")
        for binding in self.runtime_bindings:
            if binding.kind == "exact_public_approval" and self.baseline_grade != SecurityGrade.O:
                raise ValueError("public approval binding requires grade O")
            if binding.kind == "raw_pattern" and self.baseline_grade == SecurityGrade.O:
                raise ValueError("raw protective rule cannot imply grade O")
        return self


class GeneralCriterion(BaseSchema):
    category: Identifier
    name_ko: NonBlankStr
    criterion_ko: NonBlankStr
    positive_case_ko: NonBlankStr
    contrast_case_ko: NonBlankStr
    runtime_grammar: bool


class CriteriaCatalog(BaseSchema):
    catalog_id: Literal["university-asset-criteria"]
    version: Literal["0.3", "0.4"]
    scope: Literal["synthetic-university"]
    status: Literal["team-review-draft"]
    description_ko: NonBlankStr
    grade_precedence: tuple[SecurityGrade, ...]
    profiles: dict[GradeProfile, NonBlankStr]
    facts: dict[Identifier, NonBlankStr]
    asset_common_facts: tuple[Identifier, ...]
    public_required_facts: tuple[Identifier, ...]
    general_required_facts: tuple[Identifier, ...]
    assets: tuple[AssetCriterion, ...]
    general_categories: tuple[GeneralCriterion, ...]

    @model_validator(mode="after")
    def _validate_catalog(self) -> Self:
        if self.grade_precedence != (SecurityGrade.C, SecurityGrade.S, SecurityGrade.O):
            raise ValueError("grade precedence must remain C > S > O")
        if set(self.profiles) != {"baseline", "team_draft"}:
            raise ValueError("both distinct grade profiles are required")
        originals = [asset for asset in self.assets if asset.origin == "team_original_30"]
        if sorted(asset.source_no for asset in originals) != list(range(1, 31)):
            raise ValueError("all 30 original rows must be preserved exactly once")
        if len({asset.asset_id for asset in self.assets}) != len(self.assets):
            raise ValueError("asset IDs must be unique")
        if len({c.category for c in self.general_categories}) != len(self.general_categories):
            raise ValueError("general categories must be unique")
        bindings = [
            binding.rule_id
            for asset in self.assets
            for binding in asset.runtime_bindings
            if binding.rule_id is not None
        ]
        if len(set(bindings)) != len(bindings):
            raise ValueError("runtime rule IDs must be unique")
        requirements = (
            self.asset_common_facts,
            self.public_required_facts,
            self.general_required_facts,
            *(a.required_facts for a in self.assets),
        )
        for group in requirements:
            if len(set(group)) != len(group) or not set(group) <= self.facts.keys():
                raise ValueError("required facts must be known and unique")
        # Non-negotiable evidence requirements, not optional hints.
        if not {"asset_type_verified", "source_evidence_verified", "content_present"} <= set(
            self.asset_common_facts
        ):
            raise ValueError("asset identity and current source evidence are required")
        if not {
            "analysis_complete",
            "official_public_authority_verified",
            "full_content_verified",
            "no_protected_content",
        } <= set(self.public_required_facts):
            raise ValueError("public information requires independent whole-content approval")
        if not {
            "source_evidence_verified",
            "analysis_complete",
            "input_request",
            "standalone_request",
            "general_intent_verified",
            "full_content_verified",
            "non_data_bearing",
            "no_protected_content",
            "no_specific_lookup_or_action",
            "no_unverified_input_reference",
        } <= set(self.general_required_facts):
            raise ValueError("GENERAL must require positive whole-input proof")
        if "synthetic_team_profile_verified" not in self.facts:
            raise ValueError("team candidate profile requires explicit synthetic scope")
        return self

    def asset(self, asset_id: str) -> AssetCriterion | None:
        return next((item for item in self.assets if item.asset_id == asset_id), None)

    def general(self, category: str) -> GeneralCriterion | None:
        return next((item for item in self.general_categories if item.category == category), None)

    def required_for_asset(
        self, criterion: AssetCriterion, profile: GradeProfile
    ) -> tuple[str, ...]:
        if profile not in self.profiles:
            raise ValueError("unknown grade profile")
        grade = criterion.baseline_grade if profile == "baseline" else criterion.team_draft_grade
        required = (*self.asset_common_facts, *criterion.required_facts)
        if grade is SecurityGrade.O:
            required += self.public_required_facts
        if profile == "team_draft":
            required += ("synthetic_team_profile_verified",)
        return tuple(dict.fromkeys(required))

    def validate_pilot_policy(self, policy: ClassificationPolicy, profile: GradeProfile) -> None:
        """Ensure declared pilot bindings agree with the actual JSON profile."""
        if profile not in self.profiles:
            raise ValueError("unknown grade profile")
        expected_id = "university-scholarship-" + (
            "baseline" if profile == "baseline" else "team-draft"
        )
        if (policy.policy_id, policy.version, policy.organization_id) != (
            expected_id,
            self.version,
            self.scope,
        ):
            raise ValueError("policy ID/version/scope differs from catalog")
        raw = {r.rule_id: r.grade for r in policy.raw_rules}
        public = {r.rule_id for r in policy.public_approvals}
        expected_raw = {
            binding.rule_id: (
                asset.baseline_grade if profile == "baseline" else asset.team_draft_grade
            )
            for asset in self.assets
            for binding in asset.runtime_bindings
            if binding.kind == "raw_pattern"
        }
        expected_public = {
            binding.rule_id
            for asset in self.assets
            for binding in asset.runtime_bindings
            if binding.kind == "exact_public_approval"
        }
        if raw != expected_raw or public != expected_public:
            raise ValueError("runtime bindings differ from the declared asset criteria")
        expected_categories = {c.category for c in self.general_categories if c.runtime_grammar}
        actual_categories = {r.category for r in policy.general_query_rules}
        if actual_categories != expected_categories:
            raise ValueError("runtime GENERAL categories differ from catalog")
        if policy.statement_rules or policy.synthetic_public_types:
            raise ValueError("unexpected pilot policy rule families")


class CriteriaAssessment(BaseSchema):
    """Policy-only result for one asset or query, not a final input classification."""

    criterion_id: str
    catalog_version: str
    profile: GradeProfile
    classification_status: ClassificationStatus
    recommended_grade: SecurityGrade | None
    missing_facts: tuple[str, ...] = ()
    review_required: bool
    reason: Literal[
        "verified_asset",
        "verified_general",
        "missing_evidence",
        "unknown_criterion",
        "inconsistent_evidence",
    ]


def load_criteria_catalog(path: Path) -> CriteriaCatalog:
    return CriteriaCatalog.model_validate_json(Path(path).read_bytes())


def _confirmed(catalog: CriteriaCatalog, confirmed_facts: frozenset[str]) -> frozenset[str]:
    if not isinstance(confirmed_facts, frozenset) or not confirmed_facts <= catalog.facts.keys():
        raise ValueError("supply a frozenset of known, independently verified fact IDs")
    return confirmed_facts


# These facts affirmatively describe protected material. They cannot be paired
# with an assertion that the whole relevant scope contains no protected content.
_PROTECTED_FACTS = frozenset(
    {
        "personal_account_verified",
        "completed_record_verified",
        "bulk_roster_verified",
        "nonpublic_work_record",
        "credential_material_verified",
        "formal_c_designation_verified",
        "security_detail_verified",
    }
)
_GENERAL_CONFLICTS = _PROTECTED_FACTS | {
    "person_linked",
    "identifier_value_verified",
    "contact_value_verified",
}


def assess_verified_asset(
    catalog: CriteriaCatalog,
    asset_id: str,
    confirmed_facts: frozenset[str],
    *,
    profile: GradeProfile = "baseline",
) -> CriteriaAssessment:
    """Apply only the declared grade criteria to pre-verified, current-input facts."""
    confirmed = _confirmed(catalog, confirmed_facts)
    if profile not in catalog.profiles:
        raise ValueError("unknown grade profile")
    criterion = catalog.asset(asset_id)
    base = dict(criterion_id=asset_id, catalog_version=catalog.version, profile=profile)
    if criterion is None:
        return CriteriaAssessment(
            **base,
            classification_status=ClassificationStatus.UNRESOLVED,
            recommended_grade=None,
            review_required=True,
            reason="unknown_criterion",
        )
    grade = criterion.baseline_grade if profile == "baseline" else criterion.team_draft_grade
    if grade is SecurityGrade.O and confirmed & _PROTECTED_FACTS:
        return CriteriaAssessment(
            **base,
            classification_status=ClassificationStatus.UNRESOLVED,
            recommended_grade=None,
            review_required=True,
            reason="inconsistent_evidence",
        )
    required = catalog.required_for_asset(criterion, profile)
    missing = tuple(fact for fact in required if fact not in confirmed)
    if missing:
        return CriteriaAssessment(
            **base,
            classification_status=ClassificationStatus.UNRESOLVED,
            recommended_grade=None,
            missing_facts=missing,
            review_required=True,
            reason="missing_evidence",
        )
    return CriteriaAssessment(
        **base,
        classification_status=ClassificationStatus.CLASSIFIED,
        recommended_grade=grade,
        review_required="analysis_complete" not in confirmed,
        reason="verified_asset",
    )


def assess_verified_general(
    catalog: CriteriaCatalog,
    category: str,
    confirmed_facts: frozenset[str],
) -> CriteriaAssessment:
    """Assess positive generic-intent evidence; no match, guesses, or silence are not proof."""
    confirmed = _confirmed(catalog, confirmed_facts)
    base = dict(criterion_id=category, catalog_version=catalog.version, profile="baseline")
    if catalog.general(category) is None:
        return CriteriaAssessment(
            **base,
            classification_status=ClassificationStatus.UNRESOLVED,
            recommended_grade=None,
            review_required=True,
            reason="unknown_criterion",
        )
    if confirmed & _GENERAL_CONFLICTS:
        return CriteriaAssessment(
            **base,
            classification_status=ClassificationStatus.UNRESOLVED,
            recommended_grade=None,
            review_required=True,
            reason="inconsistent_evidence",
        )
    missing = tuple(fact for fact in catalog.general_required_facts if fact not in confirmed)
    if missing:
        return CriteriaAssessment(
            **base,
            classification_status=ClassificationStatus.UNRESOLVED,
            recommended_grade=None,
            missing_facts=missing,
            review_required=True,
            reason="missing_evidence",
        )
    return CriteriaAssessment(
        **base,
        classification_status=ClassificationStatus.GENERAL,
        recommended_grade=None,
        review_required=False,
        reason="verified_general",
    )
