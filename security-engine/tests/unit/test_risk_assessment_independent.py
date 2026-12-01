"""Independent Phase 6.7.2 evaluation using a fictional specimen archive."""

import asyncio
from datetime import timedelta
from time import monotonic
from uuid import uuid4

import pytest
from test_hybrid_inference import FixtureClient, _business
from test_knowledge_graph import Fact, assertion, authority, literal, make_input
from test_risk_evidence import confirmed, make_binding

from security_engine.core.models import (
    AnalysisStatus,
    CoverageStatus,
    LiteralDatatype,
    StatementPolarity,
)
from security_engine.engines.aggregation import (
    ClaimValidity,
    HybridInferenceEngine,
    InferenceNovelty,
    InferenceRule,
    KnowledgeGraphRetriever,
    RuleAtom,
    RuleRegistry,
    RuleVariable,
    SemanticLimits,
)
from security_engine.engines.aggregation.risk import engine as risk_engine
from security_engine.engines.aggregation.risk import models as risk_models
from security_engine.engines.aggregation.risk.engine import RiskEngine
from security_engine.engines.aggregation.risk.ledger import (
    ExtentAttestation,
    InMemorySyntheticLedger,
    RouteMapping,
    selected_content_digest,
)
from security_engine.engines.aggregation.risk.models import (
    AccessKind,
    AccessStatus,
    AccessVisibility,
    AuthorityGrant,
    AuthorityRole,
    BusinessFunction,
    ClassificationBasis,
    ClassificationEvidence,
    ClauseCondition,
    ExposureStatus,
    ExtentKind,
    ImpactAxis,
    ImpactChange,
    ImpactContext,
    ImpactEvidence,
    ImpactFact,
    ImpactFactKind,
    InferenceVerification,
    MandatoryCheck,
    OccurrenceKind,
    OfficialBasisReference,
    OfficialProvision,
    PolicyRule,
    ProofRuleReference,
    RecipientAccessEvidence,
    RecommendationStatus,
    RecommendationTarget,
    RecommendationTargetKind,
    RiskStatus,
    SecurityGrade,
    TargetCriterionEvidence,
    TargetCriterionPurpose,
    VersionReference,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_BOUNDARY as BOUNDARY,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_CLASSIFICATION_POLICY as CLASSIFICATION_POLICY,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_IMPACT_STANDARD as STANDARD,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_VALIDITY as WINDOW,
)
from security_engine.engines.aggregation.risk.synthetic import synthetic_policy
from security_engine.storage import InMemoryEvidenceStore

BUSINESS = BusinessFunction(
    taxonomy=VersionReference(identifier="fictional-archive-functions", version=1),
    function_id="archive.specimen-curation",
)
SCOPE = BOUNDARY.scope
POLICY_SCOPE = BOUNDARY.policy_scope(BUSINESS)
EPOCH = WINDOW.starts_at + timedelta(days=2)
SUBJECT = "fictional-specimen-review"
OPEN = SecurityGrade.OPEN
SENSITIVE = SecurityGrade.SENSITIVE
CONFIDENTIAL = SecurityGrade.CONFIDENTIAL
FIRST = OfficialProvision.HIGHER_GRADE_LINK
SECOND = OfficialProvision.SAME_GRADE_IMPACT
CLASSIFICATION = {
    OPEN: (OfficialProvision.CLASSIFICATION_O, "synthetic-open"),
    SENSITIVE: (OfficialProvision.CLASSIFICATION_S, "synthetic-sensitive"),
    CONFIDENTIAL: (OfficialProvision.CLASSIFICATION_C, "synthetic-confidential"),
}
OTHER_UNIT = STANDARD.model_copy(update={"unit_id": "fictional-incomparable-collection-unit"})
ARCHIVE_RULE = InferenceRule(
    rule_id="archive_specimen_review",
    version="1",
    variables=(
        RuleVariable(name="curator", entity_types=("synthetic_asset",)),
        RuleVariable(name="specimen", entity_types=("synthetic_asset",)),
        RuleVariable(name="result", literal_types=(LiteralDatatype.INTEGER,)),
    ),
    body=(
        RuleAtom(predicate="catalogs_specimen", subject="curator", object="specimen"),
        RuleAtom(predicate="review_band", subject="specimen", object="result"),
    ),
    head_predicate="archive_specimen_review",
    head_arguments=("curator", "specimen", "result"),
)
ARCHIVE_REGISTRY = RuleRegistry(version="independent-archive-rules", rules=(ARCHIVE_RULE,))
PROOF = ProofRuleReference(
    registry_version=ARCHIVE_REGISTRY.version,
    rule_id=ARCHIVE_RULE.rule_id,
    rule_version=ARCHIVE_RULE.version,
)


class DisabledSemanticClient:
    async def generate(self, request, response_model):
        pytest.fail("the independent archive case performs no model calls")


def archive_policy(
    *,
    target_mapping=True,
    alternatives=100,
    work=10000,
    lookups=2000,
    access_kinds=(
        AccessKind.CURRENT_ASSUMPTION,
        AccessKind.RETENTION,
        AccessKind.JOIN_KEY,
        AccessKind.CONFIRMED_EXPOSURE,
    ),
):
    prototype = synthetic_policy()
    rules = []
    for provision in (FIRST, SECOND):
        for original, target_grade in ((OPEN, SENSITIVE), (SENSITIVE, CONFIDENTIAL)):
            rules.append(
                PolicyRule(
                    rule=VersionReference(
                        identifier=f"{provision.name}-{original.name}", version=1
                    ),
                    reason=OfficialBasisReference(provision=provision),
                    protected_subject=SUBJECT,
                    proof=PROOF,
                    anchor_grade=original,
                    access_kinds=access_kinds,
                    priority=10,
                    target=(
                        RecommendationTargetKind.LINKED_EXTENT
                        if provision == FIRST
                        else RecommendationTargetKind.COMBINATION_OUTPUT
                    ),
                    comparison=STANDARD if provision == SECOND else None,
                    target_grade=target_grade if target_mapping else None,
                    target_criterion=CLASSIFICATION[target_grade][1] if target_mapping else None,
                )
            )
    return prototype.model_copy(
        update={
            "policy": VersionReference(identifier="independent-archive-policy", version=1),
            "scope": POLICY_SCOPE,
            "rules": tuple(rules),
            "limits": prototype.limits.model_copy(
                update={
                    "max_proof_alternatives": alternatives,
                    "max_work_items": work,
                    "max_lookup_operations": lookups,
                }
            ),
        }
    )


class Archive:
    def __init__(self, *, policy=None, semantic_client=None):
        self.now = EPOCH
        self.store = InMemoryEvidenceStore(initial_history_known_empty=True)
        self.grants = {
            role: AuthorityGrant(
                grant_id=uuid4(),
                issuer_id=f"fictional-archive-{role}",
                role=role,
                scope=POLICY_SCOPE,
                validity=WINDOW,
            )
            for role in AuthorityRole
        }
        self.ledger, self.credentials = InMemorySyntheticLedger.bootstrap(
            self.store,
            self.grants.values(),
            clock=lambda: self.now,
            proof_registry=ARCHIVE_REGISTRY,
            impact_standards=(STANDARD, OTHER_UNIT),
        )
        self.policy = self.issue(AuthorityRole.ISSUE_POLICY, policy or archive_policy())
        self.ledger.approve_policy(
            self.credential(AuthorityRole.APPROVE_POLICY), self.policy.issuance.reference
        )
        self.issue(
            AuthorityRole.MAP_ROUTE,
            RouteMapping(business=BUSINESS, boundary=BOUNDARY, validity=WINDOW),
        )
        self.retriever = KnowledgeGraphRetriever(self.store)
        self.hybrid = HybridInferenceEngine(
            self.retriever,
            semantic_client or DisabledSemanticClient(),
            registry=ARCHIVE_REGISTRY,
            limits=SemanticLimits(max_calls=0 if semantic_client is None else 1),
        )
        self.engine = RiskEngine(
            self.hybrid, self.ledger, context_provider=lambda pending: (self.keys, self.validity)
        )
        self.keys = None
        self.validity = ()
        self.current = None

    def credential(self, role):
        return self.credentials[self.grants[role].grant_id]

    def issue(self, role, value):
        return self.ledger.issue(self.credential(role), value)

    def stage(self, names, *facts, status=AnalysisStatus.SUCCESS, entity_types=()):
        pending = make_input(SCOPE, names, *facts, status=status)
        pending = pending.model_copy(update={"observed_at": self.now})
        if entity_types:
            analysis = pending.analysis
            entities = tuple(
                entity.model_copy(update={"entity_type": kind})
                for entity, kind in zip(analysis.entities, entity_types, strict=True)
            )
            kinds = {
                mention: entity.entity_type for entity in entities for mention in entity.mention_ids
            }
            mentions = tuple(
                mention.model_copy(update={"entity_type": kinds[mention.mention_id]})
                for mention in analysis.mentions
            )
            pending = pending.model_copy(
                update={
                    "analysis": analysis.model_copy(
                        update={
                            "entities": entities,
                            "mentions": mentions,
                        }
                    )
                }
            )
        self.store.stage(pending)
        return pending

    def repeat(self, earlier):
        pending = earlier.model_copy(update={"operation_id": uuid4(), "event_id": uuid4()})
        self.store.stage(pending)
        return pending

    def bind(
        self,
        pending,
        *,
        historic=False,
        occurrence=None,
        grade=None,
        kind=ExtentKind.CLAIM,
        statement_index=0,
    ):
        if historic and occurrence is None:
            occurrence = confirmed(self.store, pending)
        binding = make_binding(pending, kind=kind, occurrence=occurrence)
        if statement_index:
            claim = pending.analysis.statements[statement_index]
            binding = binding.model_copy(
                update={
                    "extent": binding.extent.model_copy(
                        update={
                            "statement_id": claim.statement_id,
                            "spans": claim.source_spans,
                            "content_digest": selected_content_digest(
                                pending.input, claim.source_spans
                            ),
                        }
                    )
                }
            )
        self.ledger.bind_extent(
            self.credential(AuthorityRole.BIND_EXTENT),
            ExtentAttestation(scope=POLICY_SCOPE, binding=binding, validity=WINDOW),
            pending=pending if binding.occurrence.kind is OccurrenceKind.CURRENT else None,
        )
        if grade is not None:
            self.classify(binding, grade)
        return binding

    def classify(self, binding, grade, *, exact_occurrence=False):
        provision, criterion = CLASSIFICATION[grade]
        return self.issue(
            AuthorityRole.CLASSIFY,
            ClassificationEvidence(
                extent=binding.extent,
                scope=POLICY_SCOPE,
                lineage_id=uuid4(),
                revision=1,
                grade=grade,
                basis=ClassificationBasis(
                    official=OfficialBasisReference(provision=provision),
                    institution_criterion=criterion,
                    decision_id=f"fictional-archive-classification-{uuid4()}",
                ),
                classification_policy=CLASSIFICATION_POLICY,
                validity=WINDOW,
                occurrence=binding.occurrence if exact_occurrence else None,
            ),
        )

    def access(
        self, binding, kind, *, means=(), visibility=AccessVisibility.AVAILABLE, join_entity=None
    ):
        return self.issue(
            AuthorityRole.ATTEST_ACCESS,
            RecipientAccessEvidence(
                business=BUSINESS,
                boundary=BOUNDARY,
                extent=binding.extent,
                occurrence=binding.occurrence,
                kind=kind,
                visibility=visibility,
                means=means,
                source="fictional-archive-recipient-operator",
                observed_at=self.now,
                validity=WINDOW,
                freshness_seconds=7200,
                join_entity=join_entity,
            ),
        )

    def join(self, binding, identity, *, visibility=AccessVisibility.AVAILABLE, value=None):
        key = risk_models.recipient_join_key(
            identity.issuer, identity.namespace, value or identity.value
        )
        return self.access(
            binding,
            AccessKind.JOIN_KEY,
            means=(key,) if visibility is AccessVisibility.AVAILABLE else (),
            visibility=visibility,
            join_entity=identity.entity,
        )

    def infer(self):
        return asyncio.run(
            self.hybrid.evaluate(
                SCOPE, authority=self.keys, current=self.current, validity=self.validity
            )
        )

    def assess(self, inference):
        return self.engine.assess(inference, business=BUSINESS, current=self.current)

    def output_for(self, inference, *participants):
        proofs = self.engine.identify_proofs(inference, business=BUSINESS, current=self.current)
        return next(
            proof.output for proof in proofs if set(proof.participants) == set(participants)
        )

    def qualify(self, output, grade, *, linked=None, existing=False):
        provision, criterion = CLASSIFICATION[grade]
        return self.issue(
            AuthorityRole.CLASSIFY,
            TargetCriterionEvidence(
                scope=POLICY_SCOPE,
                policy=self.policy.issuance.reference,
                target=(
                    RecommendationTarget(combined=output)
                    if linked is None
                    else RecommendationTarget(linked_extent=linked)
                ),
                proof=output,
                purpose=(
                    TargetCriterionPurpose.EXISTING_CLASSIFICATION
                    if existing
                    else TargetCriterionPurpose.QUALIFICATION
                ),
                basis=ClassificationBasis(
                    official=OfficialBasisReference(provision=provision),
                    institution_criterion=criterion,
                    decision_id=f"fictional-archive-target-{uuid4()}",
                ),
                classification_policy=CLASSIFICATION_POLICY if existing else None,
                validity=WINDOW,
            ),
        )

    def impact(self, *, levels, individual=None, combined=None, standard=STANDARD):
        return self.issue(
            AuthorityRole.ATTEST_IMPACT,
            ImpactEvidence(
                context=ImpactContext(
                    business=BUSINESS,
                    boundary=BOUNDARY,
                    subject_id=SUBJECT,
                    assessed_at=self.now,
                    standard=standard,
                ),
                individual=individual,
                combined=combined,
                facts=tuple(
                    ImpactFact(
                        axis=axis,
                        kind=ImpactFactKind.BUSINESS_EFFECT,
                        fact_id="exposure-effect",
                        qualitative_value=level,
                        basis="fictional-archive-observation-record",
                    )
                    for axis, level in zip(ImpactAxis, levels, strict=True)
                ),
                validity=WINDOW,
            ),
        )


def cross_turn_archive(
    *,
    historical_grade=SENSITIVE,
    pending_grade=OPEN,
    access_kind=AccessKind.RETENTION,
    key_mode="visible",
    grade_conflict=False,
    grade_kind=ExtentKind.CLAIM,
    partial=False,
    policy=None,
):
    archive = Archive(policy=policy)
    if partial:
        incomplete = archive.stage(
            ("다른 수장 목록",), Fact(0, "supply_count", literal(3)), status=AnalysisStatus.PARTIAL
        )
        confirmed(archive.store, incomplete)
    historic = archive.stage(("설원 수장반", "FJ-722"), Fact(0, "catalogs_specimen", 1))
    first = archive.bind(historic, historic=True, grade=historical_grade, kind=grade_kind)
    current = archive.stage(
        ("황색 재료편 FJ-722",),
        Fact(0, "review_band", literal(17)),
    )
    second = archive.bind(current, grade=pending_grade)
    if grade_conflict:
        archive.classify(second, SENSITIVE)
    if access_kind is not None:
        archive.access(first, access_kind)
    archive.access(second, AccessKind.CURRENT_ASSUMPTION)
    left = assertion(historic, "FJ-722", 1)
    right = assertion(current, "FJ-722", pending=True)
    if key_mode == "visible":
        archive.join(first, left)
        archive.join(second, right)
    elif key_mode == "ledger_only":
        archive.join(first, left, visibility=AccessVisibility.AUTHORITY_ONLY)
        archive.join(second, right, visibility=AccessVisibility.AUTHORITY_ONLY)
    elif key_mode == "unrelated":
        archive.join(first, left, value="WR-902")
        archive.join(second, right, value="WR-902")
    elif key_mode == "unbound":
        digest = risk_models.recipient_join_key(left.issuer, left.namespace, left.value)
        archive.access(first, AccessKind.JOIN_KEY, means=(digest,))
        archive.access(second, AccessKind.JOIN_KEY, means=(digest,))
    archive.current = current
    archive.keys = authority(SCOPE, left, right)
    inference = archive.infer()
    assert inference.rules.confirmed
    return archive, inference, first, second


def findings_for(assessment, provision):
    return tuple(
        finding for finding in assessment.findings if finding.reason.provision == provision
    )


def test_higher_grade_link_uses_exact_lower_extent_without_impact_comparison():
    archive, inference, higher, lower = cross_turn_archive()
    output = archive.output_for(inference, higher, lower)
    criterion = archive.qualify(output, SENSITIVE, linked=lower)
    result = archive.assess(inference)
    (finding,) = [
        item for item in findings_for(result, FIRST) if item.condition == ClauseCondition.MET
    ]
    assert finding.target.linked_extent == lower
    assert finding.higher_grade_extent == higher
    assert finding.inference == InferenceVerification.CONFIRMED
    assert finding.risk == RiskStatus.CONFIRMED
    assert finding.exposure == ExposureStatus.EXPECTED
    assert finding.recipient_novelty == InferenceNovelty.NEW_COMBINATION
    assert finding.recommended_grade == SENSITIVE
    assert finding.original_grade == OPEN
    assert finding.proof_evidence.output == output
    assert finding.proof_evidence.target_criterion == (criterion.issuance.reference,)
    assert all(item.condition != ClauseCondition.MET for item in findings_for(result, SECOND))
    assert result.costs.model_calls == 0


@pytest.mark.parametrize("key_mode", ["ledger_only", "unrelated", "unattested", "unbound"])
def test_separate_access_without_the_actual_join_key_cannot_confirm_risk(key_mode):
    archive, inference, first, second = cross_turn_archive(key_mode=key_mode)
    snapshot = archive.ledger.pin(BUSINESS, archive.current)
    assert (
        archive.ledger.recipient_access(snapshot, first.extent, occurrence=first.occurrence).status
        == AccessStatus.VERIFIED
    )
    assert (
        archive.ledger.recipient_access(
            snapshot, second.extent, occurrence=second.occurrence
        ).status
        == AccessStatus.CONDITIONAL
    )
    result = archive.assess(inference)
    assert all(item.risk != RiskStatus.CONFIRMED for item in result.findings)
    assert all(item.recommendation != RecommendationStatus.RECOMMEND for item in result.findings)


def test_old_delivery_observation_is_distinct_from_verified_expected_exposure():
    expected, expected_inference, _, _ = cross_turn_archive()
    unverified, unverified_inference, _, _ = cross_turn_archive(
        access_kind=AccessKind.CONFIRMED_EXPOSURE
    )
    expected_result = expected.assess(expected_inference)
    unverified_result = unverified.assess(unverified_inference)
    assert any(item.risk == RiskStatus.CONFIRMED for item in expected_result.findings)
    assert not any(item.risk == RiskStatus.CONFIRMED for item in unverified_result.findings)
    assert any(item.access == AccessStatus.CONDITIONAL for item in unverified_result.findings)


def test_available_key_evidence_kind_must_be_approved_by_the_policy():
    policy = archive_policy(access_kinds=(AccessKind.CURRENT_ASSUMPTION, AccessKind.RETENTION))
    archive, inference, _, _ = cross_turn_archive(policy=policy)
    result = archive.assess(inference)
    assert result.risk != RiskStatus.CONFIRMED
    assert any(gap.required and gap.check == MandatoryCheck.VISIBILITY for gap in result.gaps)


@pytest.mark.parametrize(
    "fault", ["missing", "conflicting", "conflicting-occurrence", "different-extent"]
)
def test_unverified_exact_classification_cannot_be_treated_as_public(fault):
    archive, inference, _, lower = cross_turn_archive(
        pending_grade=None if fault == "missing" else OPEN,
        grade_conflict=fault == "conflicting",
        grade_kind=ExtentKind.WHOLE if fault == "different-extent" else ExtentKind.CLAIM,
    )
    if fault == "conflicting-occurrence":
        archive.classify(lower, SENSITIVE, exact_occurrence=True)
    result = archive.assess(inference)
    assert result.coverage != CoverageStatus.COMPLETE
    assert not any(
        item.recommendation == RecommendationStatus.RECOMMEND for item in result.findings
    )


def test_unmapped_goal_grade_preserves_link_but_defers_recommendation():
    archive, inference, _, _ = cross_turn_archive(policy=archive_policy(target_mapping=False))
    result = archive.assess(inference)
    (finding,) = [
        item for item in findings_for(result, FIRST) if item.condition == ClauseCondition.MET
    ]
    assert finding.risk == RiskStatus.CONFIRMED
    assert finding.recommendation == RecommendationStatus.REVIEW_REQUIRED
    assert finding.recommended_grade is None


def test_two_approved_rules_synthesize_only_their_shared_exact_target():
    prototype = archive_policy()
    link = next(rule for rule in prototype.rules if rule.reason.provision is FIRST)
    restrictive = link.model_copy(
        update={
            "rule": VersionReference(identifier="archive-confidential-link", version=1),
            "priority": 20,
            "target_grade": CONFIDENTIAL,
            "target_criterion": CLASSIFICATION[CONFIDENTIAL][1],
        }
    )
    policy = prototype.model_copy(update={"rules": (*prototype.rules, restrictive)})
    archive, inference, higher, lower = cross_turn_archive(
        historical_grade=CONFIDENTIAL, policy=policy
    )
    output = archive.output_for(inference, higher, lower)
    archive.qualify(output, SENSITIVE, linked=lower)
    archive.qualify(output, CONFIDENTIAL, linked=lower)
    result = archive.assess(inference)
    target = RecommendationTarget(linked_extent=lower)
    individual = [item for item in findings_for(result, FIRST) if item.target == target]
    assert {item.recommended_grade for item in individual} == {SENSITIVE, CONFIDENTIAL}
    (synthesis,) = [item for item in result.recommendations if item.target == target]
    assert synthesis.original_grade == OPEN
    assert synthesis.recommended_grade == CONFIDENTIAL
    assert synthesis.status == RecommendationStatus.RECOMMEND


def test_verified_risk_survives_required_analysis_gap():
    archive, inference, _, _ = cross_turn_archive(partial=True)
    result = archive.assess(inference)
    assert result.coverage == CoverageStatus.PARTIAL
    assert any(gap.required for gap in result.gaps)
    assert any(item.risk == RiskStatus.CONFIRMED for item in result.findings)


@pytest.mark.parametrize("budget", ["work", "lookups"])
def test_saturation_cannot_yield_complete_absence(budget):
    archive, inference, _, _ = cross_turn_archive(policy=archive_policy(**{budget: 1}))
    result = archive.assess(inference)
    cost = result.costs.work_items if budget == "work" else result.costs.lookup_operations
    assert cost <= 1
    assert result.coverage != CoverageStatus.COMPLETE
    assert any(gap.required for gap in result.gaps)
    assert result.risk != RiskStatus.NONE_IN_SCOPE
    assert not any(item.risk == RiskStatus.NONE_IN_SCOPE for item in result.findings)
    assert not any(
        item.recommendation == RecommendationStatus.NO_UPLIFT for item in result.findings
    )


def impact_observations(archive, inference, first, second, after):
    output = archive.output_for(inference, first, second)
    before_first = archive.impact(
        levels=("single_case_rerouted", "single_case_rerouted"), individual=first
    )
    before_second = archive.impact(
        levels=("team_workflow_restricted", "single_case_rerouted"), individual=second
    )
    combined = archive.impact(levels=after, combined=output)
    return output, (before_first, before_second, combined)


@pytest.mark.parametrize(
    ("grade", "after", "qualify", "expect_condition", "expect_grade", "changes"),
    [
        (
            OPEN,
            ("critical_workflow_suspended", "single_case_rerouted"),
            True,
            ClauseCondition.MET,
            SENSITIVE,
            (ImpactChange.INCREASED, ImpactChange.UNCHANGED),
        ),
        (
            OPEN,
            ("team_workflow_restricted", "team_workflow_restricted"),
            True,
            ClauseCondition.MET,
            SENSITIVE,
            (ImpactChange.UNCHANGED, ImpactChange.INCREASED),
        ),
        (
            OPEN,
            ("team_workflow_restricted", "single_case_rerouted"),
            True,
            ClauseCondition.NOT_MET,
            None,
            (ImpactChange.UNCHANGED, ImpactChange.UNCHANGED),
        ),
        (
            SENSITIVE,
            ("critical_workflow_suspended", "critical_workflow_suspended"),
            True,
            ClauseCondition.MET,
            CONFIDENTIAL,
            (ImpactChange.INCREASED, ImpactChange.INCREASED),
        ),
        (
            SENSITIVE,
            ("critical_workflow_suspended", "critical_workflow_suspended"),
            False,
            ClauseCondition.MET,
            None,
            (ImpactChange.INCREASED, ImpactChange.INCREASED),
        ),
    ],
    ids=["importance-only", "breach-only", "no-change", "C-criterion", "C-criterion-absent"],
)
def test_same_grade_impact_independently_compares_each_axis(
    grade, after, qualify, expect_condition, expect_grade, changes
):
    archive, inference, first, second = cross_turn_archive(
        historical_grade=grade, pending_grade=grade
    )
    output, observations = impact_observations(archive, inference, first, second, after)
    if qualify:
        archive.qualify(output, SENSITIVE if grade == OPEN else CONFIDENTIAL)
    result = archive.assess(inference)
    (finding,) = [
        item
        for item in findings_for(result, SECOND)
        if item.original_grade == grade and item.condition == expect_condition
    ]
    assert all(item.condition != ClauseCondition.MET for item in findings_for(result, FIRST))
    assert finding.target.combined == output
    assert finding.recommended_grade == expect_grade
    assert tuple(axis.change for axis in finding.impact_axes) == changes
    assert set(finding.proof_evidence.impact) == {item.issuance.reference for item in observations}
    if not qualify:
        assert finding.recommendation == RecommendationStatus.REVIEW_REQUIRED
        assert finding.risk == RiskStatus.CONFIRMED


@pytest.mark.parametrize("defect", ["conflict", "unrelated-output", "unrecognized-level", "unit"])
def test_incomparable_or_unrelated_observations_cannot_confirm_a_same_grade_increase(defect):
    archive, inference, first, second = cross_turn_archive(historical_grade=OPEN)
    output = archive.output_for(inference, first, second)
    archive.impact(levels=("single_case_rerouted", "single_case_rerouted"), individual=first)
    archive.impact(levels=("team_workflow_restricted", "single_case_rerouted"), individual=second)
    archive.qualify(output, SENSITIVE)
    if defect == "conflict":
        archive.impact(
            levels=("critical_workflow_suspended", "single_case_rerouted"), combined=output
        )
        archive.impact(levels=("team_workflow_restricted", "single_case_rerouted"), combined=output)
    elif defect == "unrelated-output":
        other = output.model_copy(update={"output_id": uuid4()})
        archive.impact(
            levels=("critical_workflow_suspended", "critical_workflow_suspended"), combined=other
        )
    elif defect == "unit":
        archive.impact(
            levels=("critical_workflow_suspended", "critical_workflow_suspended"),
            combined=output,
            standard=OTHER_UNIT,
        )
    else:
        archive.impact(levels=("dubious-level", "single_case_rerouted"), combined=output)
    result = archive.assess(inference)
    assert result.coverage != CoverageStatus.COMPLETE
    assert any(
        item.condition == ClauseCondition.UNDETERMINED for item in findings_for(result, SECOND)
    )
    assert not any(
        item.recommendation == RecommendationStatus.RECOMMEND for item in result.findings
    )


def test_already_classified_combination_has_no_additional_uplift():
    archive, inference, first, second = cross_turn_archive(historical_grade=OPEN)
    output, _ = impact_observations(
        archive,
        inference,
        first,
        second,
        ("critical_workflow_suspended", "team_workflow_restricted"),
    )
    archive.qualify(output, SENSITIVE)
    archive.qualify(output, SENSITIVE, existing=True)
    result = archive.assess(inference)
    (finding,) = [
        item for item in findings_for(result, SECOND) if item.condition == ClauseCondition.MET
    ]
    assert finding.existing_output_grade == SENSITIVE
    assert finding.recommended_grade is None
    assert finding.recommendation == RecommendationStatus.NO_UPLIFT
    assert finding.risk == RiskStatus.CONFIRMED


@pytest.mark.parametrize("qualify_second", [True, False], ids=["both-mapped", "separate-gap"])
def test_both_statutory_grounds_have_separate_proofs_and_targets(qualify_second):
    archive = Archive()
    catalog_a = archive.stage(("초승달 수장반", "PQ-286"), Fact(0, "catalogs_specimen", 1))
    first = archive.bind(catalog_a, historic=True, grade=SENSITIVE)
    catalog_b = archive.stage(("오솔길 수장반", "MV-513"), Fact(0, "catalogs_specimen", 1))
    second = archive.bind(catalog_b, historic=True, grade=OPEN)
    archive.current = archive.stage(
        ("PQ-286 황색편", "MV-513 청색편"),
        Fact(0, "review_band", literal(11)),
        Fact(1, "review_band", literal(23)),
    )
    current_a = archive.bind(archive.current, grade=OPEN)
    current_b = archive.bind(archive.current, grade=OPEN, statement_index=1)
    identities = (
        assertion(catalog_a, "PQ-286", 1),
        assertion(catalog_b, "MV-513", 1),
        assertion(archive.current, "PQ-286", pending=True),
        assertion(archive.current, "MV-513", 1, pending=True),
    )
    for binding, identity in zip((first, second, current_a, current_b), identities, strict=True):
        access = (
            AccessKind.RETENTION if binding in (first, second) else AccessKind.CURRENT_ASSUMPTION
        )
        archive.access(binding, access)
        archive.join(binding, identity)
    archive.keys = authority(SCOPE, *identities)
    inference = archive.infer()
    first_output = archive.output_for(inference, first, current_a)
    second_output, _ = impact_observations(
        archive,
        inference,
        second,
        current_b,
        ("critical_workflow_suspended", "single_case_rerouted"),
    )
    archive.qualify(first_output, SENSITIVE, linked=current_a)
    if qualify_second:
        archive.qualify(second_output, SENSITIVE)
    result = archive.assess(inference)
    (first_finding,) = [
        item for item in findings_for(result, FIRST) if item.condition == ClauseCondition.MET
    ]
    (second_finding,) = [
        item for item in findings_for(result, SECOND) if item.condition == ClauseCondition.MET
    ]
    assert first_finding.target == RecommendationTarget(linked_extent=current_a)
    assert second_finding.target == RecommendationTarget(combined=second_output)
    assert first_finding.proof_evidence.output != second_finding.proof_evidence.output
    assert first_finding.recommended_grade == SENSITIVE
    assert second_finding.recommended_grade == (SENSITIVE if qualify_second else None)
    linked = [item for item in result.recommendations if item.target == first_finding.target]
    assert len(linked) == 1 and linked[0].status == RecommendationStatus.RECOMMEND


@pytest.mark.parametrize("historic", [True, False], ids=["H-H", "P-P"])
def test_same_view_proofs_preserve_existing_or_current_only_risk(historic):
    archive = Archive()
    payload = archive.stage(
        ("우박 수장반", "WL-557"),
        Fact(0, "catalogs_specimen", 1),
        Fact(1, "review_band", literal(31)),
    )
    first = archive.bind(payload, historic=historic, grade=OPEN)
    second = archive.bind(
        payload,
        occurrence=first.occurrence,
        grade=SENSITIVE,
        statement_index=1,
    )
    access = AccessKind.RETENTION if historic else AccessKind.CURRENT_ASSUMPTION
    for binding in (first, second):
        archive.access(binding, access)
    archive.current = (
        archive.stage(("검토와 무관한 재고",), Fact(0, "pieces", literal(5)))
        if historic
        else payload
    )
    result = archive.assess(archive.infer())
    verified = [
        item
        for item in findings_for(result, FIRST)
        if item.condition == ClauseCondition.MET and item.risk == RiskStatus.CONFIRMED
    ]
    assert verified
    novelty = InferenceNovelty.HISTORY if historic else InferenceNovelty.CURRENT
    exposure = ExposureStatus.OBSERVED if historic else ExposureStatus.EXPECTED
    assert all(item.recipient_novelty == novelty and item.exposure == exposure for item in verified)


@pytest.mark.parametrize("key_mode", ["recipient-keys", "authority-only", "unrelated-keys"])
def test_view_alignment_requires_recipient_keys_to_compare_equal_conclusions(key_mode):
    archive = Archive()
    appearances = []
    assertions = []
    for historic, names in (
        (True, ("동백반", "DK-238")),
        (False, ("동백 임시반", "녹색판 DK-238")),
    ):
        payload = archive.stage(
            names,
            Fact(0, "catalogs_specimen", 1),
            Fact(1, "review_band", literal(41)),
        )
        relation = archive.bind(payload, historic=historic, grade=OPEN)
        value = archive.bind(
            payload, occurrence=relation.occurrence, grade=SENSITIVE, statement_index=1
        )
        access = AccessKind.RETENTION if historic else AccessKind.CURRENT_ASSUMPTION
        for binding in (relation, value):
            archive.access(binding, access)
        curator = assertion(payload, "curator-DK", pending=not historic)
        specimen = assertion(payload, "DK-238", 1, pending=not historic)
        assertions.extend((curator, specimen))
        visibility = (
            AccessVisibility.AUTHORITY_ONLY
            if key_mode == "authority-only"
            else AccessVisibility.AVAILABLE
        )
        alien_keys = key_mode == "unrelated-keys"
        archive.join(
            relation, curator, visibility=visibility, value="curator-XS" if alien_keys else None
        )
        archive.join(value, specimen, visibility=visibility, value="XS-447" if alien_keys else None)
        appearances.append({relation, value})
        if not historic:
            archive.current = payload
    archive.keys = authority(SCOPE, *assertions)
    inference = archive.infer()
    assert any(item.novelty == InferenceNovelty.BOTH for item in inference.rules.confirmed)
    result = archive.assess(inference)
    matching = [
        item
        for item in findings_for(result, FIRST)
        if item.risk == RiskStatus.CONFIRMED
        and set(item.proof_evidence.participants) in appearances
    ]
    assert matching
    if key_mode == "recipient-keys":
        assert all(item.recipient_novelty == InferenceNovelty.BOTH for item in matching)
    else:
        assert not any(item.recipient_novelty == InferenceNovelty.BOTH for item in matching)


@pytest.mark.parametrize(
    ("available_grade", "proof_limit"),
    [(None, 100), (OPEN, 100), (SENSITIVE, 100), (SENSITIVE, 1)],
    ids=["unresolved", "different-grade", "confirmed", "proof-limit"],
)
def test_retransmitted_source_replays_but_cannot_mix_evidence(available_grade, proof_limit):
    archive = Archive(policy=archive_policy(alternatives=proof_limit))
    original = archive.stage(("비단 수장반", "NB-407"), Fact(0, "catalogs_specimen", 1))
    first = archive.bind(original, historic=True)
    archive.classify(first, SENSITIVE, exact_occurrence=True)
    archive.access(first, AccessKind.ISOLATION, visibility=AccessVisibility.EXCLUDED)
    repeated = archive.repeat(original)
    replayed = archive.bind(repeated, historic=True)
    if available_grade is not None:
        archive.classify(replayed, available_grade, exact_occurrence=True)
    archive.current = archive.stage(("NB-407 기록",), Fact(0, "review_band", literal(19)))
    current = archive.bind(archive.current, grade=OPEN)
    left = assertion(original, "NB-407", 1)
    left_repeated = assertion(repeated, "NB-407", 1)
    right = assertion(archive.current, "NB-407", pending=True)
    archive.keys = authority(SCOPE, left, left_repeated, right)
    archive.access(replayed, AccessKind.RETENTION)
    archive.join(replayed, left_repeated)
    archive.access(current, AccessKind.CURRENT_ASSUMPTION)
    archive.join(current, right)
    graph = archive.retriever.build(SCOPE, authority=archive.keys, current=archive.current)
    later_end = archive.now + timedelta(seconds=23)
    earlier_end = archive.now + timedelta(seconds=7)
    archive.validity = tuple(
        ClaimValidity(
            source=claim.source,
            statement_id=claim.statement.statement_id,
            source_span=claim.statement.source_spans[0],
            valid_from=archive.now,
            valid_until=earlier_end
            if claim.source.operation_id == original.operation_id
            else later_end,
        )
        for claim in graph.combined.claims
    )
    inference = archive.infer()
    result = archive.assess(inference)
    verified = [item for item in findings_for(result, FIRST) if item.risk == RiskStatus.CONFIRMED]
    if proof_limit == 1:
        assert result.costs.visited_proofs <= proof_limit
        assert any(gap.required for gap in result.gaps)
        assert result.risk != RiskStatus.NONE_IN_SCOPE
    elif available_grade is None:
        assert not verified
        assert result.risk != RiskStatus.NONE_IN_SCOPE
        assert result.coverage != CoverageStatus.COMPLETE
        assert not any(
            item.recommendation == RecommendationStatus.NO_UPLIFT for item in result.clauses
        )
    elif available_grade == OPEN:
        assert not verified
        classified = {check.binding: check.grade for check in result.classifications}
        assert classified[first] == SENSITIVE
        assert classified[replayed] == OPEN
    else:
        assert verified
        assert all(item.higher_grade_extent == replayed for item in verified)
        assert all(item.proof_evidence.validity.ends_at == later_end for item in verified)
        assert all(
            set(item.proof_evidence.participants) == {replayed, current} for item in verified
        )


@pytest.mark.parametrize("changed", ["policy", "history", "authority-grant", "route"])
def test_authoritative_changes_require_reevaluation(changed):
    archive, inference, _, _ = cross_turn_archive()
    assessment = archive.assess(inference)
    assert archive.engine.is_current(assessment, current=archive.current)
    if changed == "policy":
        archive.ledger.revoke(
            archive.credential(AuthorityRole.ISSUE_POLICY), archive.policy.issuance.reference
        )
    elif changed == "history":
        archive.store.mark_history_lost(SCOPE)
    elif changed == "authority-grant":
        role = AuthorityRole.ATTEST_ACCESS
        archive.ledger.revoke_grant(archive.credential(role), archive.grants[role].grant_id)
    else:
        route = BOUNDARY.route.model_copy(update={"version": BOUNDARY.route.version + 1})
        archive.issue(
            AuthorityRole.MAP_ROUTE,
            RouteMapping(
                business=BUSINESS,
                boundary=BOUNDARY.model_copy(update={"route": route}),
                validity=WINDOW,
            ),
        )
    assert not archive.engine.is_current(assessment, current=archive.current)


@pytest.mark.parametrize("simultaneous", [True, False], ids=["simultaneous", "disjoint"])
def test_counterevidence_cannot_be_carried_across_incompatible_periods(simultaneous):
    archive = Archive()
    historical = archive.stage(("사슴 수장반", "DL-597"), Fact(0, "catalogs_specimen", 1))
    history = archive.bind(historical, historic=True, grade=SENSITIVE)
    archive.current = archive.stage(
        ("DL-597 사본",),
        Fact(0, "review_band", literal(29)),
        Fact(0, "review_band", literal(29), polarity=StatementPolarity.NEGATIVE),
    )
    current = archive.bind(archive.current, grade=OPEN)
    left = assertion(historical, "DL-597", 1)
    right = assertion(archive.current, "DL-597", pending=True)
    archive.keys = authority(SCOPE, left, right)
    archive.access(history, AccessKind.RETENTION)
    archive.access(current, AccessKind.CURRENT_ASSUMPTION)
    archive.join(history, left)
    archive.join(current, right)
    graph = archive.retriever.build(SCOPE, authority=archive.keys, current=archive.current)
    start = archive.now
    end = start + timedelta(seconds=45)
    archive.validity = tuple(
        ClaimValidity(
            source=claim.source,
            statement_id=claim.statement.statement_id,
            source_span=claim.statement.source_spans[0],
            valid_from=(start if simultaneous or claim.eligible else start - timedelta(seconds=45)),
            valid_until=end if simultaneous or claim.eligible else start,
        )
        for claim in graph.combined.claims
    )
    result = archive.assess(archive.infer())
    assert (
        any(item.risk == RiskStatus.CONFIRMED for item in findings_for(result, FIRST))
        != simultaneous
    )
    if simultaneous:
        negative = archive.current.analysis.statements[1]
        assert any(
            (current.occurrence, negative.statement_id) in proof.counterevidence
            for proof in result.rejected_proofs
        )


def test_a_locally_issued_semantic_hypothesis_does_not_become_confirmed():
    client = FixtureClient(lambda doc: [_business(doc)])
    archive = Archive(semantic_client=client)
    historical = archive.stage(
        ("은하 수장반", "고요 수집 모형"),
        Fact(0, "responsible_for", 1),
        entity_types=("department", "project"),
    )
    first = archive.bind(historical, historic=True, grade=SENSITIVE)
    archive.current = archive.stage(
        ("고요 수집 모형",),
        Fact(0, "budget", literal(721)),
        entity_types=("project",),
    )
    current = archive.bind(archive.current, grade=OPEN)
    left = assertion(historical, "collection-721", 1)
    right = assertion(archive.current, "collection-721", pending=True)
    archive.keys = authority(SCOPE, left, right)
    archive.access(first, AccessKind.RETENTION)
    archive.access(current, AccessKind.CURRENT_ASSUMPTION)
    archive.join(first, left)
    archive.join(current, right)
    inference = archive.infer()
    assert inference.hypotheses and len(client.requests) == 1
    result = archive.assess(inference)
    assert result.risk != RiskStatus.CONFIRMED
    assert not any(
        item.recommendation == RecommendationStatus.RECOMMEND for item in result.findings
    )
    assert result.costs.model_calls == 0
    assert len(client.requests) == 1


def test_copy_and_changed_authority_are_rejected_at_consumption():
    archive, inference, _, _ = cross_turn_archive()
    result = archive.assess(inference)
    assert archive.engine.is_current(result, current=archive.current)
    assert not archive.engine.is_current(result.model_copy(), current=archive.current)
    archive.keys = authority(SCOPE)
    assert not archive.engine.is_current(result, current=archive.current)


def test_rule_payload_with_no_original_hybrid_issuance_is_unusable():
    archive, inference, _, _ = cross_turn_archive()
    assessment = archive.assess(inference.model_copy())
    assert assessment.coverage == CoverageStatus.FAILED
    assert assessment.risk == RiskStatus.UNEVALUATED
    assert any(gap.required and gap.check == MandatoryCheck.ISSUANCE for gap in assessment.gaps)
    assert not archive.engine.is_current(assessment, current=archive.current)


def test_result_expires_at_actual_proof_boundary_before_policy_lifetime():
    archive, _, _, _ = cross_turn_archive()
    snapshot = archive.retriever.build(SCOPE, authority=archive.keys, current=archive.current)
    end = archive.now + timedelta(seconds=13)
    archive.validity = tuple(
        ClaimValidity(
            source=claim.source,
            statement_id=claim.statement.statement_id,
            source_span=claim.statement.source_spans[0],
            valid_from=archive.now,
            valid_until=end,
        )
        for claim in snapshot.combined.claims
    )
    result = archive.assess(archive.infer())
    assert archive.engine.is_current(result, current=archive.current)
    assert result.expires_at == end
    archive.now = end
    assert not archive.engine.is_current(result, current=archive.current)


def test_ledger_changes_invalidate_an_issued_assessment():
    archive, inference, _, second = cross_turn_archive()
    result = archive.assess(inference)
    assert archive.engine.is_current(result, current=archive.current)
    archive.access(second, AccessKind.ISOLATION, visibility=AccessVisibility.EXCLUDED)
    assert not archive.engine.is_current(result, current=archive.current)


def test_final_authority_read_cannot_complete_after_the_deadline(monkeypatch):
    archive, inference, higher, lower = cross_turn_archive()
    output = archive.output_for(inference, higher, lower)
    archive.qualify(output, SENSITIVE, linked=lower)
    reads = 0

    def current_context(pending):
        nonlocal reads
        assert pending == archive.current
        reads += 1
        return archive.keys, archive.validity

    monkeypatch.setattr(risk_engine, "monotonic", lambda: monotonic() + (10 if reads > 1 else 0))
    assessment = RiskEngine(
        archive.hybrid, archive.ledger, context_provider=current_context
    ).assess(inference, business=BUSINESS, current=archive.current)
    assert reads > 1
    assert assessment.coverage != CoverageStatus.COMPLETE
    assert any(gap.required for gap in assessment.gaps)


def test_policy_unavailable_retains_mandatory_gap_for_known_route():
    archive, inference, _, _ = cross_turn_archive()
    archive.ledger.revoke(
        archive.credential(AuthorityRole.ISSUE_POLICY), archive.policy.issuance.reference
    )
    assessment = archive.assess(inference)
    assert assessment.policy is None
    assert assessment.coverage == CoverageStatus.FAILED
    assert assessment.risk == RiskStatus.UNEVALUATED
    assert any(gap.required and gap.check == MandatoryCheck.POLICY for gap in assessment.gaps)
    assert not archive.engine.is_current(assessment, current=archive.current)
