"""Synthetic policy from the Phase 6.7 design, for controlled development and tests."""

from datetime import UTC, datetime

from security_engine.core.models.evidence import ScopeKey

from ..rule_inference import DEFAULT_INFERENCE_REGISTRY
from .models import (
    AccessKind,
    BusinessFunction,
    ImpactAxis,
    ImpactStandard,
    InstitutionCriterion,
    InstitutionPolicySnapshot,
    OfficialBasisReference,
    OfficialProvision,
    OptionalCheck,
    PolicyLimits,
    PolicyRule,
    ProofRuleReference,
    RecipientBoundary,
    RecommendationSynthesis,
    RecommendationTargetKind,
    SecurityGrade,
    ValidityWindow,
    VersionReference,
)

SYNTHETIC_BUSINESS = BusinessFunction(
    taxonomy=VersionReference(identifier="synthetic-functions", version=1),
    function_id="training.events",
)
SYNTHETIC_SCOPE = ScopeKey(
    organization_id="SYNTH-AGENCY",
    principal_id="synthetic-principal",
    session_id="synthetic-session",
    recipient_scope_id="synthetic-recipient",
)
SYNTHETIC_BOUNDARY = RecipientBoundary(
    scope=SYNTHETIC_SCOPE,
    route=VersionReference(identifier="synthetic-route", version=1),
)
SYNTHETIC_VALIDITY = ValidityWindow(
    starts_at=datetime(2027, 1, 1, tzinfo=UTC),
    ends_at=datetime(2027, 2, 1, tzinfo=UTC),
)
SYNTHETIC_CLASSIFICATION_POLICY = VersionReference(
    identifier="synthetic-classification",
    version=1,
)
SYNTHETIC_IMPACT_STANDARD = ImpactStandard(
    comparator=VersionReference(identifier="training-exposure-impact", version=1),
    unit_id="training-team-information",
    threat_event="information_exposure",
    axes=(ImpactAxis.IMPORTANCE, ImpactAxis.BREACH_IMPACT),
)


def synthetic_policy() -> InstitutionPolicySnapshot:
    """Provide a candidate policy. Synthetic authority must publish and approve it."""
    registry_version = DEFAULT_INFERENCE_REGISTRY.version
    evaluation = ProofRuleReference(
        registry_version=registry_version,
        rule_id="responsible_evaluation",
        rule_version="1",
    )
    schedule = ProofRuleReference(
        registry_version=registry_version,
        rule_id="operating_schedule",
        rule_version="1",
    )
    access_kinds = (AccessKind.CURRENT_ASSUMPTION, AccessKind.RETENTION, AccessKind.JOIN_KEY)
    return InstitutionPolicySnapshot(
        policy=VersionReference(identifier="synthetic-v1", version=1),
        scope=SYNTHETIC_BOUNDARY.policy_scope(SYNTHETIC_BUSINESS),
        validity=SYNTHETIC_VALIDITY,
        classification_policies=(SYNTHETIC_CLASSIFICATION_POLICY,),
        criteria=(
            InstitutionCriterion(
                criterion_id="synthetic-open",
                official=OfficialBasisReference(provision=OfficialProvision.CLASSIFICATION_O),
            ),
            InstitutionCriterion(
                criterion_id="synthetic-sensitive",
                official=OfficialBasisReference(provision=OfficialProvision.CLASSIFICATION_S),
            ),
            InstitutionCriterion(
                criterion_id="synthetic-confidential",
                official=OfficialBasisReference(provision=OfficialProvision.CLASSIFICATION_C),
            ),
        ),
        rules=(
            PolicyRule(
                rule=VersionReference(identifier="linked-roster", version=1),
                reason=OfficialBasisReference(provision=OfficialProvision.HIGHER_GRADE_LINK),
                protected_subject="training-roster",
                proof=evaluation,
                anchor_grade=SecurityGrade.OPEN,
                access_kinds=access_kinds,
                priority=10,
                target=RecommendationTargetKind.LINKED_EXTENT,
                target_grade=SecurityGrade.SENSITIVE,
                target_criterion="synthetic-sensitive",
            ),
            PolicyRule(
                rule=VersionReference(identifier="internal-review-attribution", version=1),
                reason=OfficialBasisReference(provision=OfficialProvision.SAME_GRADE_IMPACT),
                protected_subject="training-team-review",
                proof=evaluation,
                anchor_grade=SecurityGrade.OPEN,
                access_kinds=access_kinds,
                priority=10,
                target=RecommendationTargetKind.COMBINATION_OUTPUT,
                comparison=SYNTHETIC_IMPACT_STANDARD,
                target_grade=SecurityGrade.SENSITIVE,
                target_criterion="synthetic-sensitive",
            ),
            PolicyRule(
                rule=VersionReference(identifier="same-grade-unchanged", version=1),
                reason=OfficialBasisReference(provision=OfficialProvision.SAME_GRADE_IMPACT),
                protected_subject="training-team-schedule",
                proof=schedule,
                anchor_grade=SecurityGrade.OPEN,
                access_kinds=access_kinds,
                priority=10,
                target=RecommendationTargetKind.COMBINATION_OUTPUT,
                comparison=SYNTHETIC_IMPACT_STANDARD,
            ),
        ),
        optional_checks=(OptionalCheck.SEMANTIC_DISCOVERY,),
        observation_seconds=7 * 86400,
        retention_seconds=7 * 86400,
        limits=PolicyLimits(
            max_proof_alternatives=100,
            max_work_items=10000,
            result_lifetime_seconds=300,
        ),
        synthesis=RecommendationSynthesis.EXACT_TARGET_HIGHEST_GRADE,
    )
