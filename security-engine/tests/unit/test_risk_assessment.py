"""Development regressions for assessment over issued synthetic evidence."""

import asyncio
from dataclasses import dataclass
from datetime import timedelta
from uuid import uuid4

import pytest
from test_risk_evidence import (
    BOUNDARY,
    BUSINESS,
    OPEN,
    POLICY_SCOPE,
    SCOPE,
    SENSITIVE,
    STANDARD,
    VALIDITY,
    Scenario,
    access_evidence,
    confirmed,
    make_binding,
    make_pending,
)

from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    CoverageStatus,
    CrossInputEntityReference,
    Entity,
    EntityEvidenceKind,
    EntityReference,
    IdentifierNamespace,
    IdentityAuthoritySnapshot,
    LiteralDatatype,
    LiteralValue,
    SourceSpan,
    Statement,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
    VerifiedIdentifier,
)
from security_engine.engines.aggregation import HybridInferenceEngine, KnowledgeGraphRetriever
from security_engine.engines.aggregation._semantic_models import SemanticLimits
from security_engine.engines.aggregation.risk.engine import RiskEngine
from security_engine.engines.aggregation.risk.ledger import RouteMapping
from security_engine.engines.aggregation.risk.models import (
    AccessKind,
    AccessStatus,
    AccessVisibility,
    AuthorityRole,
    ClassificationBasis,
    ClauseCondition,
    ExposureStatus,
    ExtentKind,
    ImpactAxis,
    ImpactChange,
    ImpactContext,
    ImpactEvidence,
    ImpactFact,
    ImpactFactKind,
    InferenceNovelty,
    MandatoryCheck,
    OfficialBasisReference,
    OfficialProvision,
    RecommendationStatus,
    RecommendationTarget,
    RiskStatus,
    TargetCriterionEvidence,
    TargetCriterionPurpose,
    recipient_join_key,
)
from security_engine.engines.aggregation.risk.synthetic import synthetic_policy

_NAMESPACE = IdentifierNamespace(issuer="test-authority", namespace="test-unit")
_VALUE = "design-lab-synthetic-system"


class _NoProvider:
    async def generate(self, *args, **kwargs):
        pytest.fail("development fixture must never call a language model")


def _record(now, label, predicate, *, history):
    old = make_pending(now)
    source = old.input.model_copy(update={"text": label})
    target = Entity(entity_id=uuid4(), entity_type="information_system")
    if history:
        actor = Entity(entity_id=uuid4(), entity_type="department")
        entities = (actor, target)
        subject = EntityReference(entity_id=actor.entity_id)
        obj = EntityReference(entity_id=target.entity_id)
    else:
        entities = (target,)
        subject = EntityReference(entity_id=target.entity_id)
        obj = LiteralValue(datatype=LiteralDatatype.STRING, value="2049-03-21")
    statement = Statement(
        statement_id=uuid4(),
        subject=subject,
        predicate=predicate,
        object=obj,
        polarity=StatementPolarity.POSITIVE,
        certainty=StatementCertainty.CERTAIN,
        is_hypothetical=False,
        origin=StatementOrigin.EXTRACTED,
        source_spans=(SourceSpan(input_id=source.input_id, start=0, end=len(label)),),
    )
    analysis = AnalysisResult(
        input=source,
        metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="design-lab-unit-test"),
        status=AnalysisStatus.SUCCESS,
        entities=entities,
        statements=(statement,),
    )
    return old.model_copy(update={"input": source, "analysis": analysis}), target


@dataclass
class _Case:
    scenario: Scenario
    policy: object
    history: object
    current: object
    authority: IdentityAuthoritySnapshot
    hybrid_result: object
    engine: RiskEngine
    descriptor: object
    rule: object

    def assess(self):
        return self.engine.assess(self.hybrid_result, business=BUSINESS, current=self.current)

    def grant_target(self, *, target=None):
        return self.scenario.ledger.issue(
            self.scenario.credential(AuthorityRole.CLASSIFY),
            TargetCriterionEvidence(
                scope=POLICY_SCOPE,
                policy=self.policy.issuance.reference,
                target=target or RecommendationTarget(combined=self.descriptor.output),
                proof=self.descriptor.output,
                purpose=TargetCriterionPurpose.QUALIFICATION,
                basis=ClassificationBasis(
                    official=OfficialBasisReference(provision=OfficialProvision.CLASSIFICATION_S),
                    institution_criterion="synthetic-sensitive",
                    decision_id="design-lab-criterion",
                ),
                validity=VALIDITY,
            ),
        )

    def observe(self, before, after):
        context = ImpactContext(
            business=BUSINESS,
            boundary=BOUNDARY,
            subject_id=self.rule.protected_subject,
            standard=STANDARD,
            assessed_at=self.scenario.clock.now,
        )
        subjects = tuple((binding, None, before) for binding in self.descriptor.participants)
        for individual, combined, values in (*subjects, (None, self.descriptor.output, after)):
            self.scenario.ledger.issue(
                self.scenario.credential(AuthorityRole.ATTEST_IMPACT),
                ImpactEvidence(
                    context=context,
                    individual=individual,
                    combined=combined,
                    facts=tuple(
                        ImpactFact(
                            axis=axis,
                            kind=ImpactFactKind.BUSINESS_EFFECT,
                            fact_id="exposure-effect",
                            qualitative_value=value,
                            basis="design-lab-observation",
                        )
                        for axis, value in zip(STANDARD.axes, values, strict=True)
                    ),
                    validity=VALIDITY,
                ),
            )


def _case(*, higher=False, visible=True, max_proofs=100):
    scenario = Scenario()
    clock = scenario.clock
    original = synthetic_policy()
    schedule = original.rules[-1]
    source = original.rules[0] if higher else schedule
    rule = source.model_copy(
        update={
            "proof": schedule.proof,
            "target_grade": SENSITIVE,
            "target_criterion": "synthetic-sensitive",
        }
    )
    published = scenario.ledger.issue(
        scenario.credential(AuthorityRole.ISSUE_POLICY),
        original.model_copy(
            update={
                "rules": (rule,),
                "limits": original.limits.model_copy(update={"max_proof_alternatives": max_proofs}),
            }
        ),
    )
    scenario.ledger.approve_policy(
        scenario.credential(AuthorityRole.APPROVE_POLICY),
        published.issuance.reference,
    )
    scenario.ledger.issue(
        scenario.credential(AuthorityRole.MAP_ROUTE),
        RouteMapping(
            business=BUSINESS,
            boundary=BOUNDARY,
            validity=VALIDITY,
        ),
    )
    old, old_entity = _record(clock.now, "시험 운영부의 가상 설비 운영", "operates", history=True)
    pending, new_entity = _record(
        clock.now,
        "가상 설비의 시험 일정",
        "scheduled_for",
        history=False,
    )
    scenario.store.stage(old)
    receipt = confirmed(scenario.store, old)
    scenario.store.stage(pending)
    history = make_binding(old, occurrence=receipt, kind=ExtentKind.CLAIM)
    current = make_binding(pending, kind=ExtentKind.CLAIM)
    scenario.bind(history)
    scenario.bind(current, pending=pending)
    assertions = []
    for binding, entity, is_pending in ((history, old_entity, False), (current, new_entity, True)):
        occurrence = binding.occurrence
        exact_entity = CrossInputEntityReference(
            scope=SCOPE,
            operation_id=occurrence.operation_id,
            input_id=occurrence.input_id,
            analysis_id=occurrence.analysis_id,
            entity_id=entity.entity_id,
            kind=EntityEvidenceKind.PENDING if is_pending else EntityEvidenceKind.CONFIRMED,
        )
        assertions.append(
            VerifiedIdentifier(
                assertion_id=uuid4(),
                entity=exact_entity,
                issuer=_NAMESPACE.issuer,
                namespace=_NAMESPACE.namespace,
                value=_VALUE,
            )
        )
        scenario.classify(binding, OPEN if is_pending or not higher else SENSITIVE)
        scenario.access(
            binding, kind=AccessKind.CURRENT_ASSUMPTION if is_pending else AccessKind.RETENTION
        )
        key = access_evidence(
            binding,
            observed_at=clock.now,
            kind=AccessKind.JOIN_KEY,
            visibility=AccessVisibility.AVAILABLE if visible else AccessVisibility.AUTHORITY_ONLY,
        ).model_copy(
            update={
                "means": (recipient_join_key(_NAMESPACE.issuer, _NAMESPACE.namespace, _VALUE),)
                if visible
                else (),
                "join_entity": exact_entity,
            }
        )
        scenario.ledger.issue(scenario.credential(AuthorityRole.ATTEST_ACCESS), key)
    authority = IdentityAuthoritySnapshot(
        scope=SCOPE,
        revision=uuid4(),
        namespaces=(_NAMESPACE,),
        assertions=tuple(assertions),
    )
    hybrid = HybridInferenceEngine(
        KnowledgeGraphRetriever(scenario.store),
        _NoProvider(),
        limits=SemanticLimits(max_calls=0),
    )
    result = asyncio.run(hybrid.evaluate(SCOPE, authority=authority, current=pending))
    engine = RiskEngine(hybrid, scenario.ledger, context_provider=lambda _: (authority, ()))
    (descriptor,) = engine.identify_proofs(result, business=BUSINESS, current=pending)
    return _Case(scenario, published, history, pending, authority, result, engine, descriptor, rule)


def test_higher_grade_has_observed_proof_and_verified_expected_exposure_without_impact():
    case = _case(higher=True)
    lower = next(item for item in case.descriptor.participants if item != case.history)
    case.grant_target(target=RecommendationTarget(linked_extent=lower))
    result = case.assess()
    (finding,) = result.findings
    assert finding.condition is ClauseCondition.MET
    assert finding.original_grade is OPEN
    assert finding.higher_grade_extent == case.history
    assert finding.exposure is ExposureStatus.EXPECTED
    assert finding.access is AccessStatus.VERIFIED
    assert finding.risk is RiskStatus.CONFIRMED
    assert finding.recipient_novelty is InferenceNovelty.NEW_COMBINATION
    assert finding.recommended_grade is SENSITIVE
    assert not finding.impact_axes
    assert result.coverage is CoverageStatus.COMPLETE
    assert result.recommendations[0].status is RecommendationStatus.RECOMMEND
    assert case.engine.is_current(result, current=case.current)


def test_independent_axis_change_requires_a_target_basis():
    case = _case()
    case.observe(
        ("single_case_rerouted", "single_case_rerouted"),
        ("team_workflow_restricted", "single_case_rerouted"),
    )
    before = case.assess()
    finding = before.findings[0]
    assert finding.condition is ClauseCondition.MET
    assert finding.recommendation is RecommendationStatus.REVIEW_REQUIRED
    assert finding.risk is RiskStatus.CONFIRMED and before.coverage is CoverageStatus.PARTIAL
    assert {axis.axis: axis.change for axis in finding.impact_axes} == {
        ImpactAxis.IMPORTANCE: ImpactChange.INCREASED,
        ImpactAxis.BREACH_IMPACT: ImpactChange.UNCHANGED,
    }
    criterion = case.grant_target()
    after = case.assess()
    assert after.recommendations[0].recommended_grade is SENSITIVE
    assert criterion.issuance.reference in after.findings[0].proof_evidence.target_criterion
    assert not case.engine.is_current(before, current=case.current)
    assert case.engine.is_current(after, current=case.current)
    assert not case.engine.is_current(after.model_copy(), current=case.current)


def test_private_identity_does_not_certify_joint_availability():
    case = _case(higher=True, visible=False)
    result = case.assess()
    (finding,) = result.findings
    assert finding.condition is ClauseCondition.MET
    assert finding.access is AccessStatus.UNKNOWN
    assert finding.risk is RiskStatus.POTENTIAL
    assert finding.exposure is ExposureStatus.UNCERTAIN
    assert finding.recommendation is RecommendationStatus.REVIEW_REQUIRED
    assert any(item.check is MandatoryCheck.VISIBILITY for item in result.gaps)


def test_result_expires_on_the_assessment_time_boundary():
    case = _case(higher=True)
    lower = next(item for item in case.descriptor.participants if item != case.history)
    case.grant_target(target=RecommendationTarget(linked_extent=lower))
    result = case.assess()
    case.scenario.clock.now = result.expires_at - timedelta(microseconds=1)
    assert case.engine.is_current(result, current=case.current)
    case.scenario.clock.now = result.expires_at
    assert not case.engine.is_current(result, current=case.current)


def test_unavailable_policy_produces_failed_unissued_diagnostic():
    case = _case(higher=True)
    first = case.assess()
    case.scenario.ledger.revoke(
        case.scenario.credential(AuthorityRole.ISSUE_POLICY),
        case.policy.issuance.reference,
    )
    result = case.assess()
    assert result.policy is None and result.coverage is CoverageStatus.FAILED
    assert result.risk is RiskStatus.UNEVALUATED
    assert result.gaps[0].check is MandatoryCheck.POLICY
    assert all(clause.condition is ClauseCondition.UNDETERMINED for clause in result.clauses)
    assert not case.engine.is_current(first, current=case.current)
    assert not case.engine.is_current(result, current=case.current)


def test_approved_work_limit_applies_before_scanning_ledger():
    case = _case()
    old_policy = case.policy.value
    policy = old_policy.model_copy(
        update={
            "policy": old_policy.policy.model_copy(
                update={"version": old_policy.policy.version + 1}
            ),
            "limits": old_policy.limits.model_copy(update={"max_work_items": 1}),
        }
    )
    publication = case.scenario.ledger.issue(
        case.scenario.credential(AuthorityRole.ISSUE_POLICY),
        policy,
    )
    case.scenario.ledger.approve_policy(
        case.scenario.credential(AuthorityRole.APPROVE_POLICY),
        publication.issuance.reference,
    )
    result = case.assess()
    assert result.coverage is CoverageStatus.FAILED and result.risk is RiskStatus.UNEVALUATED
    assert result.costs.work_items == 1 and result.costs.visited_proofs == 0
    assert not case.engine.is_current(result, current=case.current)


def test_complete_unchanged_impact_is_a_determinate_negative():
    case = _case()
    levels = ("team_workflow_restricted", "single_case_rerouted")
    case.observe(levels, levels)
    result = case.assess()
    assert result.coverage is CoverageStatus.COMPLETE
    assert result.risk is RiskStatus.NONE_IN_SCOPE
    assert result.recommendations[0].status is RecommendationStatus.NO_UPLIFT
    assert all(axis.change is ImpactChange.UNCHANGED for axis in result.findings[0].impact_axes)


def test_impact_axes_keep_a_verified_increase_alongside_a_conflict():
    case = _case()
    case.grant_target()
    before = ("single_case_rerouted", "single_case_rerouted")
    case.observe(before, ("team_workflow_restricted", "single_case_rerouted"))
    case.observe(before, ("team_workflow_restricted", "critical_workflow_suspended"))
    result = case.assess()
    finding = result.findings[0]
    assert finding.condition is ClauseCondition.MET and result.risk is RiskStatus.CONFIRMED
    assert finding.impact_axes[1].change is ImpactChange.UNDETERMINED
    assert finding.recommendation is RecommendationStatus.RECOMMEND
    assert result.coverage is CoverageStatus.PARTIAL
    assert result.recommendations[0].status is RecommendationStatus.REVIEW_REQUIRED
