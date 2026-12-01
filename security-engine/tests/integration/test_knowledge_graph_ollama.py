"""Verify that real extraction output can form a scoped, source-backed candidate."""

import asyncio
import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import OllamaClient, OllamaSettings
from security_engine.core.models import (
    AnalysisStatus,
    CrossInputEntityReference,
    EntityEvidenceKind,
    EvidenceReference,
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
from security_engine.engines.aggregation import KnowledgeGraphRetriever
from security_engine.storage import InMemoryEvidenceStore

pytestmark = pytest.mark.skipif(
    os.environ.get("N2SF_RUN_OLLAMA_INTEGRATION") != "1",
    reason="Requires local Ollama and a preinstalled model",
)


def test_real_ollama_candidate_preserves_two_original_sources():
    scope = ScopeKey(
        organization_id="synthetic-organization",
        principal_id="synthetic-principal",
        session_id="synthetic-session",
        recipient_scope_id="synthetic-recipient",
    )
    now = datetime(2026, 1, 1, tzinfo=UTC)
    texts = ("별모래부서는 잎새정보시스템을 운영한다.", "별모래부서는 구름보관시스템을 운영한다.")

    async def extract():
        settings = OllamaSettings.from_env()
        attempts = []
        async with OllamaClient(settings) as client:
            analyzer = InformationAnalyzer(client)
            for text in texts:
                source = InputData(
                    input_id=uuid4(),
                    context=InputContext(
                        request_id=uuid4(),
                        direction=InputDirection.INPUT,
                        organization_id=scope.organization_id,
                        principal_id=scope.principal_id,
                        session_id=scope.session_id,
                        destination_id="synthetic-route",
                    ),
                    text=text,
                )
                analysis, trace = await analyzer.analyze_with_trace(source)
                assert trace.llm_calls == 1 and trace.chunks[0].error is None
                assert analysis.status is AnalysisStatus.SUCCESS
                (statement,) = analysis.statements
                assert statement.predicate == "operates"
                attempts.append(
                    PendingExposure(
                        scope=scope,
                        input=source,
                        analysis=analysis,
                        observed_at=now,
                        operation_id=uuid4(),
                        event_id=uuid4(),
                    )
                )
        return attempts

    history, current = asyncio.run(extract())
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
    store.stage(current)
    namespace = IdentifierNamespace(issuer="synthetic-registry", namespace="department")
    assertions = []
    for attempt, kind in (
        (history, EntityEvidenceKind.CONFIRMED),
        (current, EntityEvidenceKind.PENDING),
    ):
        assert attempt.analysis is not None
        assertions.append(
            VerifiedIdentifier(
                assertion_id=uuid4(),
                entity=CrossInputEntityReference(
                    scope=scope,
                    operation_id=attempt.operation_id,
                    input_id=attempt.input.input_id,
                    analysis_id=attempt.analysis.metadata.analysis_id,
                    entity_id=attempt.analysis.statements[0].subject.entity_id,
                    kind=kind,
                ),
                issuer=namespace.issuer,
                namespace=namespace.namespace,
                value="synthetic-department-56",
            )
        )
    authority = IdentityAuthoritySnapshot(
        scope=scope, revision=uuid4(), namespaces=(namespace,), assertions=tuple(assertions)
    )

    before = store.snapshot(scope)
    result = KnowledgeGraphRetriever(store).evaluate(scope, authority=authority, current=current)
    assert store.snapshot(scope) == before
    assert before.token is not None
    assert store.snapshot_is_current(before.token, pending=current)
    assert not result.potential
    (candidate,) = result.confirmed
    assert {claim.source.input_id for claim in candidate.claims} == {
        history.input.input_id,
        current.input.input_id,
    }
    (link,) = candidate.identity_links
    assert link.status is IdentityLinkStatus.MATCH
    assert any(item.assertions for item in link.support)
    original_text = {history.input.input_id: texts[0], current.input.input_id: texts[1]}
    for claim in candidate.claims:
        span = claim.statement.source_spans[0]
        assert "운영한다" in original_text[span.input_id][span.start : span.end]
        if claim.source.kind is EntityEvidenceKind.CONFIRMED:
            ref = EvidenceReference(
                scope=scope,
                operation_id=claim.source.operation_id,
                input_id=claim.source.input_id,
                analysis_id=claim.source.analysis_id,
                statement_id=claim.statement.statement_id,
            )
            assert store.resolve(scope, ref, before.token).statement == claim.statement
