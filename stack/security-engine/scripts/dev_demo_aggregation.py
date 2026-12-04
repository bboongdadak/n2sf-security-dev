"""Replay registered synthetic exposures and serialize a bounded graph preview."""

import json
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import JsonValue

from security_engine.core.models import (
    AnalysisIssueCode,
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    CoverageStatus,
    CrossInputEntityReference,
    Entity,
    EntityEvidenceKind,
    EntityMention,
    EntityReference,
    EvidenceSnapshot,
    EvidenceStoreLimits,
    ExposureEvent,
    ExposureReceipt,
    ExposureState,
    IdentifierNamespace,
    IdentityAuthoritySnapshot,
    IdentityLink,
    InputContext,
    InputData,
    InputDirection,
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
    CombinationCandidate,
    GraphClaim,
    GraphLimits,
    GraphSource,
    GraphView,
    KnowledgeGraphRetriever,
)
from security_engine.storage import EvidenceStoreError, InMemoryEvidenceStore

type _JsonObject = dict[str, JsonValue]

_MAX_RESPONSE_BYTES = 24 * 1024
_MAX_NODES, _MAX_EDGES, _MAX_QUOTES = 16, 24, 32
_GRAPH_LIMITS = GraphLimits(
    max_depth=2,
    max_candidates=16,
    max_work_items=256,
    max_projection_items=256,
    max_text_codepoints=4096,
)
_STORE_LIMITS = EvidenceStoreLimits(
    max_scopes=2,
    max_operations_per_scope=4,
    max_inputs_per_scope=3,
    max_entities_per_scope=12,
    max_statements_per_scope=8,
    max_bytes_per_scope=16 * 1024,
)
_REGISTRY = IdentifierNamespace(issuer="phase68-demo", namespace="rehearsal-directory")
_CLOCK = datetime(2026, 1, 1, tzinfo=UTC)


@dataclass(frozen=True)
class _Name:
    text: str
    entity_type: str
    registry_key: str | None = None


@dataclass(frozen=True)
class _Turn:
    quote: str
    names: tuple[_Name, _Name]
    predicate: str
    state: ExposureState
    prefix: str = ""
    partial: bool = False
    other_recipient: bool = False
    replay_previous: bool = False


_DRUM = _Turn(
    "물결반이 달북 장치를 운영한다.",
    (_Name("물결반", "team", "crew-1"), _Name("달북 장치", "asset", "drum-1")),
    "operates",
    ExposureState.SENT_CONFIRMED,
    "모의 종이극 점검 🎭 e\u0301\n",
)
_SCENARIOS = {
    "paper-theatre": (
        _DRUM,
        replace(_DRUM, replay_previous=True),
        _Turn(
            "연습용 북은 그림자 리허설에 배정됐다.",
            (_Name("연습용 북", "asset", "drum-1"), _Name("그림자 리허설", "activity")),
            "scheduled_for",
            ExposureState.PENDING,
            "리허설 메모 👩🏽‍🎨\n",
        ),
    ),
    "paper-theatre-hold": (
        _Turn(
            "모래반이 유리별 장치를 운영한다.",
            (_Name("모래반", "team"), _Name("유리별 장치", "asset")),
            "operates",
            ExposureState.SENT_CONFIRMED,
        ),
        _Turn(
            "딴무대반이 유리별 장치를 운영한다.",
            (_Name("딴무대반", "team"), _Name("유리별 장치", "asset")),
            "operates",
            ExposureState.SENT_CONFIRMED,
            other_recipient=True,
        ),
        _Turn(
            "빗방울반이 유리별 장치를 운영한다.",
            (_Name("빗방울반", "team"), _Name("유리별 장치", "asset")),
            "operates",
            ExposureState.BLOCKED,
        ),
        _Turn(
            "종이숲반이 유리별 장치를 운영한다.",
            (_Name("종이숲반", "team"), _Name("유리별 장치", "asset")),
            "operates",
            ExposureState.DELIVERY_UNKNOWN,
        ),
        _Turn(
            "유리별 장치는 달그림 리허설에 배정됐다.",
            (_Name("유리별 장치", "asset"), _Name("달그림 리허설", "activity")),
            "scheduled_for",
            ExposureState.PENDING,
            "남은 문장이 누락된 모의 메모\n",
            partial=True,
        ),
    ),
}


def _id(key: str) -> UUID:
    return uuid5(NAMESPACE_URL, f"n2sf/phase68/{key}")


def _make_pending(key: str, scope: ScopeKey, turn: _Turn, minute: int) -> PendingExposure:
    data = InputData(
        input_id=_id(f"{key}/input"),
        context=InputContext(
            request_id=_id(f"{key}/request"),
            direction=InputDirection.INPUT,
            organization_id=scope.organization_id,
            principal_id=scope.principal_id,
            session_id=scope.session_id,
            destination_id="demo-route",
        ),
        text=turn.prefix + turn.quote,
    )
    start = len(turn.prefix)
    mentions = []
    entities = []
    for index, name in enumerate(turn.names):
        mention_start = start + turn.quote.index(name.text)
        mention = EntityMention(
            mention_id=_id(f"{key}/mention/{index}"),
            entity_type=name.entity_type,
            source_span=SourceSpan(
                input_id=data.input_id, start=mention_start, end=mention_start + len(name.text)
            ),
        )
        mentions.append(mention)
        entities.append(
            Entity(
                entity_id=_id(f"{key}/entity/{index}"),
                entity_type=name.entity_type,
                mention_ids=(mention.mention_id,),
            )
        )
    statement = Statement(
        statement_id=_id(f"{key}/statement"),
        subject=EntityReference(entity_id=entities[0].entity_id),
        predicate=turn.predicate,
        object=EntityReference(entity_id=entities[1].entity_id),
        origin=StatementOrigin.EXTRACTED,
        polarity=StatementPolarity.POSITIVE,
        certainty=StatementCertainty.CERTAIN,
        is_hypothetical=False,
        source_spans=(SourceSpan(input_id=data.input_id, start=start, end=len(data.text)),),
    )
    return PendingExposure(
        scope=scope,
        operation_id=_id(f"{key}/operation"),
        event_id=_id(f"{key}/stage"),
        observed_at=_CLOCK + timedelta(minutes=minute),
        input=data,
        analysis=AnalysisResult(
            input=data,
            metadata=AnalysisMetadata(analysis_id=_id(f"{key}/analysis"), analyzer="phase68-demo"),
            status=AnalysisStatus.PARTIAL if turn.partial else AnalysisStatus.SUCCESS,
            issues=(AnalysisIssueCode.INCOMPLETE,) if turn.partial else (),
            entities=tuple(entities),
            mentions=tuple(mentions),
            statements=(statement,),
        ),
    )


def _record(
    store: InMemoryEvidenceStore, pending: PendingExposure, state: ExposureState, event_id: UUID
) -> None:
    confirmed = state is ExposureState.SENT_CONFIRMED
    event = ExposureEvent(
        scope=pending.scope,
        operation_id=pending.operation_id,
        event_id=event_id,
        observed_at=pending.observed_at + timedelta(seconds=1),
        state=state,
        actual_scope=pending.scope if confirmed else None,
        actual_input=pending.input if confirmed else None,
        actual_analysis=pending.analysis if confirmed else None,
    )
    if state is ExposureState.BLOCKED:
        store.record(event)
        return
    token = store.snapshot(pending.scope).token
    if token is None:
        raise EvidenceStoreError("demo reservation snapshot is unavailable")
    store.record(event, store.reserve(pending.scope, pending.operation_id, token))


def _assertions(turn: _Turn, pending: PendingExposure, key: str) -> list[VerifiedIdentifier]:
    analysis = pending.analysis
    assert analysis is not None
    return [
        VerifiedIdentifier(
            assertion_id=_id(f"{key}/directory/{index}"),
            entity=CrossInputEntityReference(
                scope=pending.scope,
                operation_id=pending.operation_id,
                input_id=pending.input.input_id,
                analysis_id=analysis.metadata.analysis_id,
                entity_id=entity.entity_id,
                kind=(
                    EntityEvidenceKind.PENDING
                    if turn.state is ExposureState.PENDING
                    else EntityEvidenceKind.CONFIRMED
                ),
            ),
            issuer=_REGISTRY.issuer,
            namespace=_REGISTRY.namespace,
            value=name.registry_key,
        )
        for index, (entity, name) in enumerate(zip(analysis.entities, turn.names, strict=True))
        if name.registry_key is not None
    ]


def _replay(
    scenario_id: str, turns: tuple[_Turn, ...]
) -> tuple[InMemoryEvidenceStore, PendingExposure, IdentityAuthoritySnapshot]:
    scope = ScopeKey(
        organization_id="demo-paper-theatre",
        principal_id="demo-sender",
        session_id=scenario_id,
        recipient_scope_id="demo-recipient",
    )
    other_scope = scope.model_copy(update={"recipient_scope_id": "demo-other-recipient"})
    store = InMemoryEvidenceStore(_STORE_LIMITS, initial_history_known_empty=True)
    assertions = []
    pending: PendingExposure | None = None
    for index, turn in enumerate(turns):
        key = f"{scenario_id}/{index}"
        if turn.replay_previous:
            assert pending is not None
            pending = PendingExposure(
                scope=pending.scope,
                operation_id=_id(f"{key}/operation"),
                event_id=_id(f"{key}/stage"),
                observed_at=_CLOCK + timedelta(minutes=index),
                input=pending.input,
                analysis=pending.analysis,
            )
        else:
            pending = _make_pending(
                key, other_scope if turn.other_recipient else scope, turn, index
            )
        store.stage(pending)
        if turn.state is not ExposureState.PENDING:
            _record(store, pending, turn.state, _id(f"{key}/outcome"))
        if pending.scope == scope and turn.state in (
            ExposureState.SENT_CONFIRMED,
            ExposureState.PENDING,
        ):
            assertions.extend(_assertions(turn, pending, key))
    assert (
        pending is not None and pending.scope == scope and turns[-1].state is ExposureState.PENDING
    )
    return (
        store,
        pending,
        IdentityAuthoritySnapshot(
            scope=scope,
            revision=_id(f"{scenario_id}/directory"),
            namespaces=(_REGISTRY,),
            assertions=tuple(assertions),
        ),
    )


class _ProjectionGap(ValueError):
    pass


def _quote(data: InputData, span: SourceSpan) -> _JsonObject:
    if span.input_id != data.input_id or not 0 <= span.start < span.end <= len(data.text):
        raise _ProjectionGap("evidence_unavailable")
    return {"start": span.start, "end": span.end, "quote": data.text[span.start : span.end]}


def _occurrence_id(event_id: UUID, artifact_id: UUID) -> str:
    return f"{event_id}:{artifact_id}"


@dataclass(frozen=True)
class _Projection:
    store: InMemoryEvidenceStore
    snapshot: EvidenceSnapshot
    pending: PendingExposure
    receipt: ExposureReceipt

    def _source(self, source: GraphSource) -> tuple[ExposureReceipt, InputData]:
        if source.kind is EntityEvidenceKind.CONFIRMED:
            record = next(
                (r for r in self.snapshot.confirmed if r.receipt.event_id == source.event_id), None
            )
            if record is None:
                raise _ProjectionGap("evidence_unavailable")
            receipt, data = record.receipt, record.input
            expected, analysis_id = ExposureState.SENT_CONFIRMED, receipt.actual_analysis_id
        else:
            receipt, data = self.receipt, self.pending.input
            expected, analysis_id = ExposureState.PENDING, receipt.candidate_analysis_id
        if (
            receipt.state is not expected
            or receipt.scope != source.scope
            or receipt.event_id != source.event_id
            or receipt.operation_id != source.operation_id
            or data.input_id != source.input_id
            or analysis_id != source.analysis_id
        ):
            raise _ProjectionGap("evidence_unavailable")
        return receipt, data

    def _claim_text(
        self, claim: GraphClaim, receipt: ExposureReceipt, data: InputData
    ) -> InputData:
        if receipt.event_id != claim.source.event_id:
            raise _ProjectionGap("evidence_unavailable")
        if claim.source.kind is EntityEvidenceKind.PENDING:
            analysis = self.pending.analysis
            if analysis is not None and claim.statement in analysis.statements:
                return data
        elif (
            reference := claim.evidence_reference
        ) is not None and self.snapshot.token is not None:
            evidence = self.store.resolve(claim.source.scope, reference, self.snapshot.token)
            if (
                evidence.receipt == receipt
                and evidence.input == data
                and evidence.statement == claim.statement
            ):
                return evidence.input
        raise _ProjectionGap("evidence_unavailable")

    def view(
        self, view: GraphView
    ) -> tuple[_JsonObject, dict[str, _JsonObject], dict[CrossInputEntityReference, str]]:
        if (
            len(view.entities) > _MAX_NODES
            or len(view.claims) + len(view.links) > _MAX_EDGES
            or sum(len(node.mentions) for node in view.entities)
            + sum(len(claim.statement.source_spans) for claim in view.claims)
            > _MAX_QUOTES
        ):
            raise _ProjectionGap("output_graph_limit")
        originals = {}
        sources: dict[str, _JsonObject] = {}
        for source in view.sources:
            receipt, data = self._source(source)
            originals[source.operation_id] = receipt, data
            sources[str(source.event_id)] = {
                "event_id": str(source.event_id),
                "operation_id": str(source.operation_id),
                "input_id": str(source.input_id),
                "analysis_id": str(source.analysis_id) if source.analysis_id else None,
                "kind": source.kind,
                "exposure_state": receipt.state,
                "sequence": receipt.sequence,
                "analysis_status": source.analysis_status,
                "analysis_issues": list(source.analysis_issues),
                "text": data.text,
            }
        nodes = []
        edges = []
        node_ids = {}
        for node in view.entities:
            ref = node.reference
            receipt, data = originals[ref.operation_id]
            node_id = _occurrence_id(receipt.event_id, ref.entity_id)
            node_ids[ref] = node_id
            nodes.append(
                {
                    "id": node_id,
                    "event_id": str(receipt.event_id),
                    "entity_id": str(ref.entity_id),
                    "canonical_id": str(node.canonical_id),
                    "entity_type": node.entity.entity_type,
                    "mentions": [
                        {"mention_id": str(mention.mention_id), **_quote(data, mention.source_span)}
                        for mention in node.mentions
                    ],
                }
            )
        for claim in view.claims:
            statement = claim.statement
            receipt, data = originals[claim.source.operation_id]
            data = self._claim_text(claim, receipt, data)
            edges.append(
                {
                    "id": _occurrence_id(receipt.event_id, statement.statement_id),
                    "event_id": str(receipt.event_id),
                    "statement_id": str(statement.statement_id),
                    "subject": node_ids[claim.subject],
                    "object": node_ids[claim.object_entity]
                    if claim.object_entity is not None
                    else None,
                    "predicate": statement.predicate,
                    "origin": statement.origin,
                    "polarity": statement.polarity,
                    "certainty": statement.certainty,
                    "is_hypothetical": statement.is_hypothetical,
                    "novel_current": claim.novel_current,
                    "quotes": [_quote(data, span) for span in statement.source_spans],
                }
            )
        return (
            {
                "coverage": view.coverage,
                "source_event_ids": list(sources),
                "nodes": nodes,
                "edges": edges,
                "identity_links": [_link(link, node_ids) for link in view.links],
            },
            sources,
            node_ids,
        )


def _link(link: IdentityLink, node_ids: dict[CrossInputEntityReference, str]) -> _JsonObject:
    return {
        "left": node_ids[link.left],
        "right": node_ids[link.right],
        "status": link.status,
        "reasons": list(link.reasons),
    }


def _candidate(
    candidate: CombinationCandidate, node_ids: dict[CrossInputEntityReference, str]
) -> _JsonObject:
    return {
        "kind": candidate.kind,
        "mode": candidate.mode,
        "exposure_kind": EntityEvidenceKind.PENDING,
        "claim_ids": [
            _occurrence_id(claim.source.event_id, claim.statement.statement_id)
            for claim in candidate.claims
        ],
        "reversed_claims": list(candidate.reversed_claims),
        "identity_links": [_link(link, node_ids) for link in candidate.identity_links],
        "current_node": node_ids[candidate.current_entity] if candidate.current_entity else None,
    }


def _encode(body: _JsonObject) -> bytes:
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _render(
    scenario_id: str,
    store: InMemoryEvidenceStore,
    pending: PendingExposure,
    authority: IdentityAuthoritySnapshot,
) -> bytes:
    retriever = KnowledgeGraphRetriever(store, limits=_GRAPH_LIMITS)
    result = retriever.evaluate(pending.scope, authority=authority, current=pending)
    snapshot = store.snapshot(pending.scope)
    projection_gaps: list[str] = []
    gaps: _JsonObject = {
        "coverage": list(result.coverage_issues),
        "identity": list(result.identity_issues),
        "graph": list(result.issues),
        "projection": projection_gaps,
    }
    views: _JsonObject = {"history": None, "current": None, "combined": None}
    sources: dict[str, _JsonObject] = {}
    candidates = []
    coverage = result.coverage
    graph = result.snapshot
    if (
        graph.token is not None
        and snapshot.token == graph.token
        and retriever.is_current(graph, authority=authority, current=pending)
    ):
        receipt = store.operation(pending.scope, pending.operation_id)
        projection = _Projection(store, snapshot, pending, receipt)
        for name, view in (
            ("history", graph.history),
            ("current", graph.current),
            ("combined", graph.combined),
        ):
            if view is None:
                continue
            try:
                projected, emitted, node_ids = projection.view(view)
                if name == "combined":
                    candidates = [
                        _candidate(item, node_ids)
                        for item in (*result.confirmed, *result.potential)
                    ]
                views[name] = projected
                sources.update(emitted)
            except (_ProjectionGap, EvidenceStoreError, KeyError) as error:
                gap = str(error) if isinstance(error, _ProjectionGap) else "evidence_unavailable"
                if gap not in projection_gaps:
                    projection_gaps.append(gap)
    else:
        projection_gaps.append("evidence_unavailable")
    if projection_gaps and not sources:
        coverage = CoverageStatus.FAILED
    elif projection_gaps and coverage is CoverageStatus.COMPLETE:
        coverage = CoverageStatus.PARTIAL
    body = {
        "scenario_id": scenario_id,
        "mode": "synthetic_preview",
        "status": "preview" if coverage is CoverageStatus.COMPLETE else "hold",
        "coverage": coverage,
        "gaps": gaps,
        "work_items": result.work_items,
        "sources": sources,
        "views": views,
        "candidates": candidates,
    }
    encoded = _encode(body)
    if len(encoded) <= _MAX_RESPONSE_BYTES:
        return encoded
    projection_gaps.append("response_byte_limit")
    return _encode(
        {
            **body,
            "status": "hold",
            "coverage": CoverageStatus.FAILED,
            "sources": {},
            "views": dict.fromkeys(views),
            "candidates": [],
        }
    )


def preview_aggregation(scenario_id: str) -> bytes:
    """Return UTF-8 JSON for a server-owned scenario, rejecting any other ID."""
    if type(scenario_id) is not str or len(scenario_id) > 32 or scenario_id not in _SCENARIOS:
        raise ValueError("unknown aggregation demo scenario")
    return _render(scenario_id, *_replay(scenario_id, _SCENARIOS[scenario_id]))
