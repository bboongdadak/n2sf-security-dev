"""Exercise real local extraction, graph identity, and rule proof on synthetic text."""

import asyncio
import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import OllamaClient, OllamaSettings
from security_engine.core.models import (
    AnalysisStatus,
    CoverageIssue,
    CrossInputEntityReference,
    EntityEvidenceKind,
    EntityReference,
    ExposureEvent,
    ExposureState,
    IdentifierNamespace,
    IdentityAuthoritySnapshot,
    IdentityLinkStatus,
    InputContext,
    InputData,
    InputDirection,
    PendingExposure,
    ScopeKey,
    VerifiedIdentifier,
)
from security_engine.engines.aggregation import (
    InferenceNovelty,
    InferenceRule,
    KnowledgeGraphRetriever,
    RuleAtom,
    RuleInferenceEngine,
    RuleRegistry,
    RuleVariable,
)
from security_engine.storage import InMemoryEvidenceStore

pytestmark = pytest.mark.skipif(
    os.environ.get("N2SF_RUN_OLLAMA_INTEGRATION") != "1",
    reason="Requires local Ollama and a preinstalled model",
)


def test_real_ollama_extraction_feeds_default_and_registered_rules():
    scope = ScopeKey(
        organization_id="rule-fixture-organization",
        principal_id="rule-fixture-principal",
        session_id="rule-fixture-session",
        recipient_scope_id="rule-fixture-recipient",
    )
    now = datetime(2026, 2, 1, tzinfo=UTC)
    texts = (
        "비늘꽃부서는 솔바람정보시스템을 운영한다.",
        "솔바람정보시스템의 일정은 2043년 9월 17일이다.",
        "비늘꽃부서는 잎새보관시스템을 사용한다.",
    )

    async def extract():
        attempts = []
        async with OllamaClient(OllamaSettings.from_env()) as client:
            analyzer = InformationAnalyzer(client)
            for raw in texts:
                data = InputData(
                    input_id=uuid4(),
                    context=InputContext(
                        request_id=uuid4(),
                        direction=InputDirection.INPUT,
                        organization_id=scope.organization_id,
                        principal_id=scope.principal_id,
                        session_id=scope.session_id,
                        destination_id="rule-fixture-route",
                    ),
                    text=raw,
                )
                analysis, trace = await analyzer.analyze_with_trace(data)
                assert trace.llm_calls == 1 and trace.chunks[0].error is None
                attempts.append(
                    PendingExposure(
                        scope=scope,
                        input=data,
                        analysis=analysis,
                        observed_at=now,
                        operation_id=uuid4(),
                        event_id=uuid4(),
                    )
                )
        return attempts

    history, current, third = asyncio.run(extract())
    assert history.analysis is not None and current.analysis is not None
    operates = next(item for item in history.analysis.statements if item.predicate == "operates")
    schedules = next(
        item for item in current.analysis.statements if item.predicate == "scheduled_for"
    )
    assert isinstance(operates.object, EntityReference)

    store = InMemoryEvidenceStore(initial_history_known_empty=True)
    store.stage(history)
    token = store.snapshot(scope).token
    assert token is not None
    reservation = store.reserve(scope, history.operation_id, token)
    store.record(
        ExposureEvent(
            event_id=uuid4(),
            operation_id=history.operation_id,
            scope=scope,
            state=ExposureState.SENT_CONFIRMED,
            observed_at=now,
            actual_input=history.input,
            actual_analysis=history.analysis,
            actual_scope=scope,
        ),
        reservation,
    )

    def identity_for(pending, old_entity, new_entity):
        namespace = IdentifierNamespace(issuer="rule-fixture-registry", namespace="asset")
        return IdentityAuthoritySnapshot(
            scope=scope,
            revision=uuid4(),
            namespaces=(namespace,),
            assertions=tuple(
                VerifiedIdentifier(
                    assertion_id=uuid4(),
                    entity=CrossInputEntityReference(
                        scope=scope,
                        operation_id=attempt.operation_id,
                        input_id=attempt.input.input_id,
                        analysis_id=attempt.analysis.metadata.analysis_id,
                        entity_id=entity,
                        kind=kind,
                    ),
                    issuer=namespace.issuer,
                    namespace=namespace.namespace,
                    value="fixture-asset-961",
                )
                for attempt, entity, kind in (
                    (history, old_entity, EntityEvidenceKind.CONFIRMED),
                    (pending, new_entity, EntityEvidenceKind.PENDING),
                )
            ),
        )

    def assert_sources(result, conclusion, expected, identity_status, rule_id):
        (proof_root,) = conclusion.proof_roots
        nodes = result.proof.nodes
        root = nodes[proof_root]
        assert root.rule_id == rule_id
        assert root.arguments == conclusion.arguments
        proof_claims = [
            nodes[child].claim for child in root.children if nodes[child].claim is not None
        ]
        assert {claim.statement.statement_id for claim in proof_claims} == set(expected)
        (identity,) = [
            nodes[child].identity_link
            for child in root.children
            if nodes[child].identity_link is not None
        ]
        assert identity.status is identity_status
        originals = {item.input.input_id: item.input.text for item in (history, current, third)}
        for claim in proof_claims:
            span = claim.statement.source_spans[0]
            assert (
                expected[claim.statement.statement_id]
                in originals[span.input_id][span.start : span.end]
            )
            if claim.evidence_reference is not None:
                evidence = store.resolve(scope, claim.evidence_reference, result.snapshot.token)
                assert evidence.statement == claim.statement

    store.stage(current)
    authority = identity_for(current, operates.object.entity_id, schedules.subject.entity_id)
    retriever = KnowledgeGraphRetriever(store)
    engine = RuleInferenceEngine(retriever)
    before = store.snapshot(scope)
    result = engine.evaluate(scope, authority=authority, current=current)
    if current.analysis.status is AnalysisStatus.PARTIAL:
        assert not result.confirmed and CoverageIssue.ANALYSIS_PARTIAL in result.coverage_issues
        (conclusion,) = result.potential
        assert conclusion.novelty is InferenceNovelty.UNDETERMINED
        identity_status = IdentityLinkStatus.UNRESOLVED
    else:
        (conclusion,) = result.confirmed
        assert conclusion.novelty is InferenceNovelty.NEW_COMBINATION
        identity_status = IdentityLinkStatus.MATCH
    assert conclusion.predicate == "operating_schedule"
    assert conclusion.arguments[2].literal.value == "2043-09-17"
    assert not result.rejected and result.snapshot.token is not None
    assert engine.is_current(result, authority=authority, current=current)
    assert_sources(
        result,
        conclusion,
        {operates.statement_id: "운영한다", schedules.statement_id: "2043년 9월 17일"},
        identity_status,
        "operating_schedule",
    )
    assert store.snapshot(scope) == before

    assert third.analysis is not None
    assert history.analysis.status is third.analysis.status is AnalysisStatus.SUCCESS
    uses = next(item for item in third.analysis.statements if item.predicate == "uses")
    custom = InferenceRule(
        rule_id="operation_and_use",
        version="1",
        variables=(
            RuleVariable(name="unit", entity_types=("department",)),
            RuleVariable(name="operated", entity_types=("information_system",)),
            RuleVariable(name="used", entity_types=("information_system",)),
        ),
        body=(
            RuleAtom(predicate="operates", subject="unit", object="operated"),
            RuleAtom(predicate="uses", subject="unit", object="used"),
        ),
        head_predicate="operation_and_use",
        head_arguments=("unit", "operated", "used"),
    )
    store.stage(third)
    authority = identity_for(third, operates.subject.entity_id, uses.subject.entity_id)
    before = store.snapshot(scope)
    engine = RuleInferenceEngine(retriever, registry=RuleRegistry(version="test", rules=(custom,)))
    result = engine.evaluate(scope, authority=authority, current=third)
    (conclusion,) = result.confirmed
    assert not result.potential and conclusion.novelty is InferenceNovelty.NEW_COMBINATION
    assert_sources(
        result,
        conclusion,
        {operates.statement_id: "운영한다", uses.statement_id: "사용한다"},
        IdentityLinkStatus.MATCH,
        "operation_and_use",
    )
    assert store.snapshot(scope) == before
