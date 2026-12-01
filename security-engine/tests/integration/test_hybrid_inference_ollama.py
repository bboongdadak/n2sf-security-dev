"""Exercise bounded hybrid inference with the actual local Qwen3 provider."""

import asyncio
import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from security_engine.core.llm import OllamaClient, OllamaSettings
from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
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


def _record(text, labels_and_types, predicate, *, value=None):
    source = InputData(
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
    return PendingExposure(
        event_id=uuid4(),
        operation_id=uuid4(),
        scope=_SCOPE,
        input=source,
        observed_at=_NOW,
        analysis=AnalysisResult(
            input=source,
            metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic-hybrid-fixture"),
            status=AnalysisStatus.SUCCESS,
            entities=tuple(entities),
            mentions=tuple(mentions),
            statements=(claim,),
        ),
    )


def _assertion(record, entity_index, kind):
    return VerifiedIdentifier(
        assertion_id=uuid4(),
        entity=CrossInputEntityReference(
            scope=_SCOPE,
            operation_id=record.operation_id,
            input_id=record.input.input_id,
            analysis_id=record.analysis.metadata.analysis_id,
            entity_id=record.analysis.entities[entity_index].entity_id,
            kind=kind,
        ),
        issuer=_NAMESPACE.issuer,
        namespace=_NAMESPACE.namespace,
        value="fixture-asset-frost",
    )


def test_real_ollama_semantic_response_preserves_independent_rule_result():
    history = _record(
        "서리꽃운영반은 겨울연못정보시스템을 운영한다.",
        (("서리꽃운영반", "department"), ("겨울연못정보시스템", "information_system")),
        "operates",
    )
    current = _record(
        "겨울연못정보시스템의 일정은 2047년 2월 11일이다.",
        (("겨울연못정보시스템", "information_system"),),
        "scheduled_for",
        value="2047-02-11",
    )
    authority = IdentityAuthoritySnapshot(
        scope=_SCOPE,
        revision=uuid4(),
        namespaces=(_NAMESPACE,),
        assertions=(
            _assertion(history, 1, EntityEvidenceKind.CONFIRMED),
            _assertion(current, 0, EntityEvidenceKind.PENDING),
        ),
    )
    store = InMemoryEvidenceStore(initial_history_known_empty=True)
    store.stage(history)
    reservation = store.reserve(_SCOPE, history.operation_id, store.snapshot(_SCOPE).token)
    store.record(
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
    settings = OllamaSettings.from_env()

    async def run():
        async with OllamaClient(settings) as client:
            engine = HybridInferenceEngine(KnowledgeGraphRetriever(store), client)
            result = await engine.evaluate(_SCOPE, authority=authority, current=current)
            assert engine.is_current(result, authority=authority, current=current)
            return result

    result = asyncio.run(run())
    assert result.metrics.calls == 1 and result.metrics.model == settings.model
    assert 0 < result.metrics.input_tokens <= 3584 and 0 < result.metrics.output_tokens <= 512
    assert not set(result.issues) & {
        SemanticIssue.INVALID_RESPONSE,
        SemanticIssue.MODEL_UNAVAILABLE,
        SemanticIssue.DEADLINE,
        SemanticIssue.GENERATION_INTERRUPTED,
    }
    (confirmed,) = result.rules.confirmed
    assert confirmed.predicate == "operating_schedule"
    assert confirmed.arguments[-1].literal.value == "2047-02-11"
    assert confirmed.novelty is InferenceNovelty.NEW_COMBINATION
    assert not result.hypotheses and not result.counterevidence
    for match in result.matches:
        assert match.rule_roots == confirmed.proof_roots
        assert {item.claim.source.input_id for item in match.evidence} == {
            history.input.input_id,
            current.input.input_id,
        }
    assert store.snapshot(_SCOPE) == before
