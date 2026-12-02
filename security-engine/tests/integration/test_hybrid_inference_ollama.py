"""Exercise bounded hybrid inference with the actual local Qwen3 provider."""

import asyncio
import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import OllamaClient, OllamaSettings
from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    CoverageStatus,
    CrossInputEntityReference,
    Entity,
    EntityEvidenceKind,
    EntityMention,
    EntityReference,
    ExposureEvent,
    ExposureState,
    IdentifierNamespace,
    IdentityAuthoritySnapshot,
    InputContext,
    InputData,
    InputDirection,
    LiteralDatatype,
    LiteralValue,
    PendingExposure,
    ScopeKey,
    SourceSpan,
    Statement,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
    VerifiedIdentifier,
)
from security_engine.engines.aggregation import (
    HybridInferenceEngine,
    InferenceNovelty,
    KnowledgeGraphRetriever,
    SemanticIssue,
)
from security_engine.engines.aggregation.risk.engine import RiskEngine
from security_engine.engines.aggregation.risk.ledger import (
    ExtentAttestation,
    InMemorySyntheticLedger,
    RouteMapping,
    selected_content_digest,
)
from security_engine.engines.aggregation.risk.models import (
    AccessKind,
    AccessVisibility,
    AssetReference,
    AuthorityGrant,
    AuthorityRole,
    ClassificationBasis,
    ClassificationEvidence,
    ClauseCondition,
    ExposureOccurrence,
    ExposureStatus,
    ExtentBinding,
    ExtentKind,
    InformationExtent,
    OccurrenceKind,
    OfficialBasisReference,
    OfficialProvision,
    ProofRuleReference,
    RecipientAccessEvidence,
    RecipientBoundary,
    RecommendationStatus,
    RecommendationTarget,
    RiskStatus,
    SecurityGrade,
    TargetCriterionEvidence,
    TargetCriterionPurpose,
    ValidityWindow,
    VersionReference,
    recipient_join_key,
    text_digest,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_BUSINESS,
    SYNTHETIC_CLASSIFICATION_POLICY,
    synthetic_policy,
)
from security_engine.storage import InMemoryEvidenceStore

pytestmark = pytest.mark.skipif(
    os.environ.get("N2SF_RUN_OLLAMA_INTEGRATION") != "1",
    reason="Requires local Ollama and a preinstalled model",
)

_SCOPE = ScopeKey(
    organization_id="hybrid-fixture-organization",
    principal_id="hybrid-fixture-principal",
    session_id="hybrid-fixture-session",
    recipient_scope_id="hybrid-fixture-recipient",
)
_NOW = datetime(2026, 2, 8, tzinfo=UTC)
_NAMESPACE = IdentifierNamespace(issuer="hybrid-fixture-registry", namespace="asset")


def _input(text):
    return InputData(
        input_id=uuid4(),
        context=InputContext(
            request_id=uuid4(),
            direction=InputDirection.INPUT,
            organization_id=_SCOPE.organization_id,
            principal_id=_SCOPE.principal_id,
            session_id=_SCOPE.session_id,
            destination_id="hybrid-fixture-route",
        ),
        text=text,
    )


def _pending(source, analysis):
    return PendingExposure(
        event_id=uuid4(),
        operation_id=uuid4(),
        scope=_SCOPE,
        input=source,
        observed_at=_NOW,
        analysis=analysis,
    )


def _record(text, labels_and_types, predicate, *, value=None):
    source = _input(text)
    mentions, entities = [], []
    for label, kind in labels_and_types:
        start = text.index(label)
        mention_id = uuid4()
        mentions.append(
            EntityMention(
                mention_id=mention_id,
                entity_type=kind,
                source_span=SourceSpan(
                    input_id=source.input_id, start=start, end=start + len(label)
                ),
            )
        )
        entities.append(Entity(entity_id=uuid4(), entity_type=kind, mention_ids=(mention_id,)))
    obj = (
        LiteralValue(datatype=LiteralDatatype.STRING, value=value)
        if value is not None
        else EntityReference(entity_id=entities[1].entity_id)
    )
    claim = Statement(
        statement_id=uuid4(),
        subject=EntityReference(entity_id=entities[0].entity_id),
        predicate=predicate,
        object=obj,
        polarity=StatementPolarity.POSITIVE,
        certainty=StatementCertainty.CERTAIN,
        is_hypothetical=False,
        origin=StatementOrigin.EXTRACTED,
        source_spans=(SourceSpan(input_id=source.input_id, start=0, end=len(text)),),
    )
    return _pending(
        source,
        AnalysisResult(
            input=source,
            metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic-hybrid-fixture"),
            status=AnalysisStatus.SUCCESS,
            entities=tuple(entities),
            mentions=tuple(mentions),
            statements=(claim,),
        ),
    )


def _assertion(record, entity_id, kind):
    return VerifiedIdentifier(
        assertion_id=uuid4(),
        entity=CrossInputEntityReference(
            scope=_SCOPE,
            operation_id=record.operation_id,
            input_id=record.input.input_id,
            analysis_id=record.analysis.metadata.analysis_id,
            entity_id=entity_id,
            kind=kind,
        ),
        issuer=_NAMESPACE.issuer,
        namespace=_NAMESPACE.namespace,
        value="fixture-asset-frost",
    )


def _issue_risk_basis(store, history, receipt, current):
    boundary = RecipientBoundary(
        scope=_SCOPE,
        route=VersionReference(identifier=current.input.context.destination_id, version=1),
    )
    scope = boundary.policy_scope(SYNTHETIC_BUSINESS)
    validity = ValidityWindow(starts_at=_NOW - timedelta(days=1), ends_at=_NOW + timedelta(days=1))
    grants = {
        role: AuthorityGrant(
            grant_id=uuid4(), issuer_id=f"fixture-{role}", role=role, scope=scope, validity=validity
        )
        for role in AuthorityRole
    }
    ledger, credentials = InMemorySyntheticLedger.bootstrap(
        store, grants.values(), clock=lambda: _NOW
    )
    by_role = {role: credentials[grant.grant_id] for role, grant in grants.items()}
    ledger.issue(
        by_role[AuthorityRole.MAP_ROUTE],
        RouteMapping(business=SYNTHETIC_BUSINESS, boundary=boundary, validity=validity),
    )
    policy = synthetic_policy()
    rule = policy.rules[0].model_copy(
        update={
            "proof": ProofRuleReference(
                registry_version=policy.rules[0].proof.registry_version,
                rule_id="operating_schedule",
                rule_version="1",
            )
        }
    )
    policy = policy.model_copy(update={"scope": scope, "validity": validity, "rules": (rule,)})
    publication = ledger.issue(by_role[AuthorityRole.ISSUE_POLICY], policy).issuance.reference
    ledger.approve_policy(by_role[AuthorityRole.APPROVE_POLICY], publication)

    bindings = []
    fixtures = (
        (
            history,
            receipt.event_id,
            OccurrenceKind.CONFIRMED,
            SecurityGrade.OPEN,
            OfficialProvision.CLASSIFICATION_O,
            "synthetic-open",
            AccessKind.RETENTION,
        ),
        (
            current,
            current.event_id,
            OccurrenceKind.CURRENT,
            SecurityGrade.SENSITIVE,
            OfficialProvision.CLASSIFICATION_S,
            "synthetic-sensitive",
            AccessKind.CURRENT_ASSUMPTION,
        ),
    )
    for pending, event, occurrence, grade, provision, criterion, availability in fixtures:
        claim = pending.analysis.statements[0]
        binding = ExtentBinding(
            extent=InformationExtent(
                asset=AssetReference(
                    asset=VersionReference(
                        identifier=f"fixture-{pending.input.input_id}", version=1
                    ),
                    content_digest=text_digest(pending.input.text),
                ),
                kind=ExtentKind.CLAIM,
                statement_id=claim.statement_id,
                spans=claim.source_spans,
                content_digest=selected_content_digest(pending.input, claim.source_spans),
            ),
            occurrence=ExposureOccurrence(
                kind=occurrence,
                scope=_SCOPE,
                operation_id=pending.operation_id,
                event_id=event,
                input_id=pending.input.input_id,
                analysis_id=pending.analysis.metadata.analysis_id,
            ),
        )
        bindings.append(binding)
        ledger.bind_extent(
            by_role[AuthorityRole.BIND_EXTENT],
            ExtentAttestation(scope=scope, binding=binding, validity=validity),
            pending=current if occurrence is OccurrenceKind.CURRENT else None,
        )
        ledger.issue(
            by_role[AuthorityRole.CLASSIFY],
            ClassificationEvidence(
                extent=binding.extent,
                occurrence=binding.occurrence,
                scope=scope,
                lineage_id=uuid4(),
                revision=1,
                grade=grade,
                basis=ClassificationBasis(
                    official=OfficialBasisReference(provision=provision),
                    institution_criterion=criterion,
                    decision_id=f"fixture-grade-{grade}",
                ),
                classification_policy=SYNTHETIC_CLASSIFICATION_POLICY,
                validity=validity,
            ),
        )
        for kind in (availability, AccessKind.JOIN_KEY):
            join_entity = None
            if kind is AccessKind.JOIN_KEY:
                is_current = occurrence is OccurrenceKind.CURRENT
                identity_kind = (
                    EntityEvidenceKind.PENDING if is_current else EntityEvidenceKind.CONFIRMED
                )
                reference = claim.subject if is_current else claim.object
                assert isinstance(reference, EntityReference)
                join_entity = _assertion(pending, reference.entity_id, identity_kind).entity
            ledger.issue(
                by_role[AuthorityRole.ATTEST_ACCESS],
                RecipientAccessEvidence(
                    business=SYNTHETIC_BUSINESS,
                    boundary=boundary,
                    extent=binding.extent,
                    occurrence=binding.occurrence,
                    kind=kind,
                    visibility=AccessVisibility.AVAILABLE,
                    join_entity=join_entity,
                    means=(
                        recipient_join_key(
                            _NAMESPACE.issuer, _NAMESPACE.namespace, "fixture-asset-frost"
                        ),
                    )
                    if kind is AccessKind.JOIN_KEY
                    else (),
                    source="fixture-recipient-evidence",
                    observed_at=_NOW,
                    validity=validity,
                    freshness_seconds=3600,
                ),
            )
    return ledger, by_role[AuthorityRole.CLASSIFY], publication, validity, scope, bindings[0]


@pytest.mark.parametrize("natural", [False, True], ids=["fixed-evidence", "natural-extraction"])
def test_real_ollama_semantic_response_preserves_independent_rule_result(natural):
    settings = OllamaSettings.from_env()
    operation_text = "서리꽃운영반은 겨울연못정보시스템을 운영한다."
    schedule_text = "겨울연못정보시스템의 일정은 2047년 2월 11일이다."

    async def extract_records():
        async with OllamaClient(settings) as client:
            analyzer = InformationAnalyzer(client)
            operation = _input("서리꽃운영부는 겨울연못정보시스템을 운영한다.")
            schedule = _input("겨울연못정보시스템의 정기 점검 일정은 2047년 2월 11일이다.")
            operation_result, operation_trace = await analyzer.analyze_with_trace(operation)
            schedule_result, schedule_trace = await analyzer.analyze_with_trace(schedule)
            assert operation_trace.llm_calls == schedule_trace.llm_calls == 1
            for source, result in ((operation, operation_result), (schedule, schedule_result)):
                (statement,) = result.statements
                assert len(statement.source_spans) == 1
                span = statement.source_spans[0]
                assert span.input_id == source.input_id and (span.start, span.end) == (
                    0,
                    len(source.text),
                )
            return _pending(operation, operation_result), _pending(schedule, schedule_result)

    if natural:
        history, current = asyncio.run(extract_records())
    else:
        history = _record(
            operation_text,
            (("서리꽃운영반", "department"), ("겨울연못정보시스템", "information_system")),
            "operates",
        )
        current = _record(
            schedule_text,
            (("겨울연못정보시스템", "information_system"),),
            "scheduled_for",
            value="2047-02-11",
        )
    (operation,) = history.analysis.statements
    (schedule,) = current.analysis.statements
    assert operation.predicate == "operates" and isinstance(operation.object, EntityReference)
    assert schedule.predicate == "scheduled_for" and isinstance(schedule.object, LiteralValue)
    assert schedule.object.value == "2047-02-11"
    authority = IdentityAuthoritySnapshot(
        scope=_SCOPE,
        revision=uuid4(),
        namespaces=(_NAMESPACE,),
        assertions=(
            _assertion(history, operation.object.entity_id, EntityEvidenceKind.CONFIRMED),
            _assertion(current, schedule.subject.entity_id, EntityEvidenceKind.PENDING),
        ),
    )
    store = InMemoryEvidenceStore(initial_history_known_empty=True)
    store.stage(history)
    reservation = store.reserve(_SCOPE, history.operation_id, store.snapshot(_SCOPE).token)
    receipt = store.record(
        ExposureEvent(
            event_id=uuid4(),
            operation_id=history.operation_id,
            scope=_SCOPE,
            state=ExposureState.SENT_CONFIRMED,
            observed_at=_NOW,
            actual_input=history.input,
            actual_analysis=history.analysis,
            actual_scope=_SCOPE,
        ),
        reservation,
    )
    store.stage(current)
    before = store.snapshot(_SCOPE)

    async def run():
        async with OllamaClient(settings) as client:
            engine = HybridInferenceEngine(KnowledgeGraphRetriever(store), client)
            result = await engine.evaluate(_SCOPE, authority=authority, current=current)
            assert engine.is_current(result, authority=authority, current=current)
            return engine, result

    hybrid, result = asyncio.run(run())
    assert result.metrics.calls == 1 and result.metrics.model == settings.model
    assert 0 < result.metrics.input_tokens <= 3584 and 0 < result.metrics.output_tokens <= 512
    assert not set(result.issues) & {
        SemanticIssue.INVALID_RESPONSE,
        SemanticIssue.MODEL_UNAVAILABLE,
        SemanticIssue.DEADLINE,
        SemanticIssue.GENERATION_INTERRUPTED,
    }
    incomplete = any(item.analysis.status is AnalysisStatus.PARTIAL for item in (history, current))
    assert result.rules.snapshot.combined
    assert {item.source.input_id for item in result.rules.snapshot.combined.claims} == {
        history.input.input_id,
        current.input.input_id,
    }
    if incomplete:
        assert not result.rules.confirmed and result.rules.coverage is CoverageStatus.PARTIAL
        (conclusion,) = result.rules.potential
        assert conclusion.novelty is InferenceNovelty.UNDETERMINED
    else:
        (conclusion,) = result.rules.confirmed
        assert conclusion.novelty is InferenceNovelty.NEW_COMBINATION
    assert conclusion.predicate == "operating_schedule"
    assert conclusion.arguments[-1].literal.value == "2047-02-11"
    assert not result.hypotheses and not result.counterevidence
    for match in result.matches:
        assert match.rule_roots == conclusion.proof_roots
        assert {item.claim.source.input_id for item in match.evidence} == {
            history.input.input_id,
            current.input.input_id,
        }

    ledger, classifier, publication, validity, scope, lower = _issue_risk_basis(
        store, history, receipt, current
    )
    risk_engine = RiskEngine(hybrid, ledger, context_provider=lambda _: (authority, ()))
    if incomplete:
        assert not risk_engine.identify_proofs(result, business=SYNTHETIC_BUSINESS, current=current)
        assessment = risk_engine.assess(result, business=SYNTHETIC_BUSINESS, current=current)
        assert assessment.coverage is CoverageStatus.PARTIAL
        assert any(gap.required for gap in assessment.gaps)
        assert any(
            item.risk is RiskStatus.POTENTIAL and item.condition is ClauseCondition.UNDETERMINED
            for item in assessment.findings
        )
        assert not any(
            item.recommendation is RecommendationStatus.RECOMMEND for item in assessment.findings
        )
        assert risk_engine.is_current(assessment, current=current)
        assert store.snapshot(_SCOPE) == before
        return
    (proof,) = risk_engine.identify_proofs(result, business=SYNTHETIC_BUSINESS, current=current)
    ledger.issue(
        classifier,
        TargetCriterionEvidence(
            scope=scope,
            policy=publication,
            target=RecommendationTarget(linked_extent=lower),
            proof=proof.output,
            purpose=TargetCriterionPurpose.QUALIFICATION,
            basis=ClassificationBasis(
                official=OfficialBasisReference(provision=OfficialProvision.CLASSIFICATION_S),
                institution_criterion="synthetic-sensitive",
                decision_id="fixture-linked-schedule",
            ),
            validity=validity,
        ),
    )
    assessment = risk_engine.assess(result, business=SYNTHETIC_BUSINESS, current=current)
    (finding,) = [item for item in assessment.findings if item.condition is ClauseCondition.MET]
    assert finding.risk is RiskStatus.CONFIRMED and finding.exposure is ExposureStatus.EXPECTED
    assert finding.recommendation is RecommendationStatus.RECOMMEND
    assert finding.recommended_grade is SecurityGrade.SENSITIVE
    assert assessment.costs.model_calls == 0
    assert risk_engine.is_current(assessment, current=current)
    assert store.snapshot(_SCOPE) == before
