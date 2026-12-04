"""Project bound natural-run extraction results for the dedicated Phase 6.9 scorer."""

from hashlib import sha256
from math import inf
from uuid import UUID

from pydantic import ValidationError

from security_engine.core.extraction import AnalysisTrace, EntityType, Predicate
from security_engine.core.extraction.trace import ChunkTrace
from security_engine.core.models import (
    AnalysisResult,
    AnalysisStatus,
    EntityReference,
    ExposureState,
    InputData,
    SourceSpan,
    Statement,
    StatementOrigin,
)
from security_engine.storage import EvidenceStoreError, InMemoryEvidenceStore

from .phase69_natural_corpus import PilotSession
from .phase69_natural_driver import _OBSERVED_STATES, NaturalTurn, SequenceResult, TurnResult
from .phase69_natural_replay import build_natural_turns
from .phase69_natural_session import ObservedSession
from .phase69_ollama_observer import OllamaObservation, Stage

_ENTITY_TYPES = frozenset(item.value for item in EntityType)
_PREDICATES = frozenset(item.value for item in Predicate)
_POST_RESPONSE_CODES = (None, "generation_interrupted", "response_json", "response_schema")


class ExtractionProjectionError(ValueError):
    """A measured extraction could not be bound to its registered raw occurrence."""


def _digest(value: str) -> str:
    return sha256(value.encode("utf-8")).hexdigest()


def _label(value: str, vocabulary: frozenset[str]) -> str:
    return value if value in vocabulary else f"sha256:{_digest(value)}"


def _in_source(start: int, end: int, source: InputData) -> bool:
    return type(start) is int and type(end) is int and 0 <= start < end <= len(source.text)


def _span(span: SourceSpan, source: InputData) -> dict[str, int]:
    if span.input_id != source.input_id or not _in_source(span.start, span.end, source):
        raise ExtractionProjectionError("source_span_mismatch")
    return {"start": span.start, "end": span.end}


def _bound_analysis(
    plan: NaturalTurn, measured: TurnResult, store: InMemoryEvidenceStore
) -> AnalysisResult:
    pending = measured.pending
    if (
        pending.input != plan.input
        or pending.scope != plan.scope
        or pending.operation_id != plan.operation_id
        or pending.event_id != plan.stage_event_id
        or pending.observed_at != plan.staged_at
        or measured.observed != plan.observed
    ):
        raise ExtractionProjectionError("measured_turn_mismatch")

    analysis = pending.analysis
    if analysis is None:
        raise ExtractionProjectionError("missing_root_analysis")
    receipt = measured.receipt
    final_event = plan.observed
    if (
        analysis.input != plan.input
        or receipt.scope != plan.scope
        or receipt.operation_id != plan.operation_id
        or receipt.event_id != (final_event.event_id if final_event else plan.stage_event_id)
        or receipt.observed_at != (final_event.observed_at if final_event else plan.staged_at)
        or receipt.candidate_input_id != plan.input.input_id
        or receipt.candidate_analysis_id != analysis.metadata.analysis_id
        or receipt.candidate_analysis_status != analysis.status
    ):
        raise ExtractionProjectionError("root_analysis_binding_mismatch")

    state = _OBSERVED_STATES[final_event.outcome] if final_event else ExposureState.PENDING
    if (
        final_event is not None
        and state is ExposureState.SENT_CONFIRMED
        and final_event.actual_scope != plan.scope
    ):
        state = ExposureState.DELIVERY_UNKNOWN
    actual = (
        (plan.input.input_id, analysis.metadata.analysis_id, analysis.status)
        if state is ExposureState.SENT_CONFIRMED
        else (None, None, None)
    )
    if receipt.state is not state or actual != (
        receipt.actual_input_id,
        receipt.actual_analysis_id,
        receipt.actual_analysis_status,
    ):
        raise ExtractionProjectionError("transport_receipt_mismatch")

    try:
        ledger_receipt = store.operation(plan.scope, plan.operation_id)
    except EvidenceStoreError:
        raise ExtractionProjectionError("ledger_binding_mismatch") from None
    if receipt != ledger_receipt:
        raise ExtractionProjectionError("ledger_binding_mismatch")
    if state is ExposureState.SENT_CONFIRMED:
        for record in store.snapshot(plan.scope).confirmed:
            if record.receipt.operation_id == plan.operation_id and (
                record.receipt != receipt
                or record.input != plan.input
                or record.analysis != analysis
            ):
                raise ExtractionProjectionError("ledger_binding_mismatch")

    try:
        return AnalysisResult.model_validate(analysis)
    except ValidationError:
        raise ExtractionProjectionError("invalid_root_analysis") from None


def _claim(statement: Statement, source: InputData, entities: dict[UUID, int]) -> dict[str, object]:
    target = statement.object
    if isinstance(target, EntityReference):
        obj = {"kind": "entity", "entity_index": entities[target.entity_id]}
    else:
        obj = {"kind": "literal", "datatype": target.datatype.value, "value_span": None}
        if isinstance(target.value, str):
            obj["value_sha256"] = _digest(target.value)
        else:
            obj["value"] = target.value
    return {
        "subject": {"entity_index": entities[statement.subject.entity_id]},
        "predicate": _label(statement.predicate, _PREDICATES),
        "object": obj,
        "polarity": statement.polarity.value,
        "certainty": statement.certainty.value,
        "is_hypothetical": statement.is_hypothetical,
        "source_spans": [
            _span(span, source)
            for span in sorted(statement.source_spans, key=lambda s: (s.start, s.end))
        ],
    }


def _attempted_chunks(trace: AnalysisTrace, source: InputData) -> tuple[ChunkTrace, ...]:
    attempted = []
    covered = start = 0
    for index, chunk in enumerate(trace.chunks):
        if not _in_source(chunk.start, chunk.end, source) or not (
            start <= chunk.start <= covered < chunk.end
        ):
            raise ExtractionProjectionError("trace_offset_mismatch")
        if chunk.error == "unprocessed":
            if (
                index != len(trace.chunks) - 1
                or chunk.start != covered
                or chunk.end != len(source.text)
                or chunk.metadata is not None
                or chunk.raw is not None
                or chunk.invalid_candidates
            ):
                raise ExtractionProjectionError("trace_window_mismatch")
        else:
            attempted.append(chunk)
        covered, start = chunk.end, chunk.start
    if trace.chunks and covered != len(source.text):
        raise ExtractionProjectionError("trace_window_mismatch")
    llm_statuses = [stage.status for stage in trace.stages if stage.stage == "llm"]
    expected_statuses = ("completed", "incomplete") if attempted else ("skipped",)
    if (
        type(trace.llm_calls) is not int
        or trace.llm_calls != len(attempted)
        or len(llm_statuses) > 1
        or any(status not in expected_statuses for status in llm_statuses)
    ):
        raise ExtractionProjectionError("trace_attempt_count_mismatch")
    return tuple(attempted)


def _diagnostics(
    trace: AnalysisTrace, source: InputData, attempted: tuple[ChunkTrace, ...], mentions: set[UUID]
) -> dict[str, object] | None:
    for item in (*trace.rule_candidates, *trace.normalizations):
        _span(item.source_span, source)
    if any(item.mention_id not in mentions for item in trace.mentions):
        raise ExtractionProjectionError("trace_mention_mismatch")

    # The analyzer supplies diagnostic codes alongside separately stored raw candidates.
    rejections = []
    for item in trace.rejections:
        span = item.source_span
        source_span = _span(span, source) if span is not None else None
        if item.chunk_start is not None:
            if type(item.chunk_start) is not int or not any(
                chunk.start == item.chunk_start and _in_diagnostic_window(item.reason, span, chunk)
                for chunk in attempted
            ):
                raise ExtractionProjectionError("trace_offset_mismatch")
        rejections.append(
            {
                "stage": item.stage,
                "reason": item.reason,
                "category": item.category,
                "chunk_start": item.chunk_start,
                "source_span": source_span,
            }
        )
    if not (
        trace.rule_candidates
        or trace.normalizations
        or trace.mentions
        or trace.findings
        or any(item.source_span is not None for item in trace.rejections)
    ):
        return None

    chunks = []
    for chunk in trace.chunks:
        if chunk.error is not None or chunk.invalid_candidates:
            chunks.append(
                {
                    "start": chunk.start,
                    "end": chunk.end,
                    "error": chunk.error,
                    "invalid_candidates": [
                        {"collection": item.collection, "index": item.index}
                        for item in chunk.invalid_candidates
                    ],
                }
            )
    return {
        "rejections": rejections,
        "findings": [
            {
                "reason": item.reason,
                "source_span": _span(item.source_span, source),
                "disposition": item.disposition,
                "kind": item.kind,
            }
            for item in trace.findings
        ],
        "chunk_issues": chunks,
    }


def _in_diagnostic_window(reason: str, span: SourceSpan | None, chunk: ChunkTrace) -> bool:
    if span is None:
        return True
    # The analyzer can extend a mention left to its determiner or an evidence
    # span to its source context. These diagnostics still touch the window.
    if reason == "unresolved_coreference":
        return chunk.start < span.end <= chunk.end
    if reason == "reference_at_wrong_position":
        return span.start < chunk.end and chunk.start < span.end
    return chunk.start <= span.start < span.end <= chunk.end


def _requires_chat(chunk: ChunkTrace) -> bool:
    return (
        chunk.error is None
        or chunk.metadata is not None
        or chunk.raw is not None
        or bool(chunk.invalid_candidates)
        or chunk.error in ("llm_invalid_json", "llm_generation_incomplete")
    )


type AttemptScopes = dict[tuple[int, Stage], tuple[bool, ...] | None]


def _minimum_missing_posts(
    attempts: AttemptScopes, rows: dict[tuple[int, Stage], list[OllamaObservation]], total: int
) -> float:
    unknown_total = total - sum(len(required or ()) for required in attempts.values())
    if unknown_total < 0:
        raise ExtractionProjectionError("observation_scope_mismatch")

    # At each boundary, subtract preceding known attempts from the ordinal.
    # This position stays fixed across a known stage and can only increase
    # across an unknown stage. Round down to the nearest change point: all
    # row bounds and POST matches are preserved, as is the order of positions.
    changes = {0, unknown_total}
    buckets = []
    known_before = 0
    for scope, requires_chat in attempts.items():
        count = len(requires_chat or ())
        scoped_rows = rows.get(scope, [])
        lower, upper = 0, unknown_total
        if scoped_rows:
            lower = scoped_rows[-1].generate_attempt - known_before - count
            upper = scoped_rows[0].generate_attempt - known_before - 1
        changes.update((lower, upper + 1))

        required_offsets = [i for i, needs_post in enumerate(requires_chat or (), 1) if needs_post]
        adjustments: dict[int, float] = {}
        for row in scoped_rows:
            for offset in required_offsets:
                position = row.generate_attempt - known_before - offset
                changes.update((position, position + 1))
                adjustments[position] = (
                    adjustments.get(position, 0) - 1 if row.chat_post_attempts else inf
                )
        buckets.append((requires_chat is None, lower, upper, len(required_offsets), adjustments))
        known_before += count

    positions = sorted(position for position in changes if 0 <= position <= unknown_total)
    # Each state carries the cheapest complete prefix for that position.
    # Infinity preserves structural feasibility when a retained zero blocks a POST.
    costs: dict[int, float] = {0: 0}
    for unknown, lower, upper, required_posts, adjustments in buckets:
        if unknown:
            # Retained rows must follow the start and lie at or before the end.
            next_costs = {}
            best = None
            for position in positions:
                if position <= upper and position in costs:
                    cost = costs[position]
                    best = cost if best is None else min(best, cost)
                if position >= lower and best is not None:
                    next_costs[position] = best
            costs = next_costs
        else:
            costs = {
                position: cost + required_posts + adjustments.get(position, 0)
                for position, cost in costs.items()
                if lower <= position <= upper
            }
    if unknown_total not in costs:
        raise ExtractionProjectionError("observation_scope_mismatch")
    return costs[unknown_total]


def _bound_observations(
    session: PilotSession,
    measured: ObservedSession,
    attempts: AttemptScopes,
) -> None:
    total, posts, dropped = (
        measured.generate_attempts,
        measured.chat_post_attempts,
        measured.dropped_observations,
    )
    if (
        any(type(count) is not int or count < 0 for count in (total, posts, dropped))
        or len(measured.observations) + dropped != total
        or posts > total
    ):
        raise ExtractionProjectionError("observation_count_mismatch")

    rows: dict[tuple[int, Stage], list[OllamaObservation]] = {}
    previous_attempt = recorded_posts = 0
    previous_scope = (0, "")
    for row in measured.observations:
        scope = row.turn_ref, row.stage
        if (
            type(row.case_ref) is not int
            or type(row.turn_ref) is not int
            or type(row.stage) is not str
            or row.case_ref != session.case_number
            or scope not in attempts
            or scope < previous_scope
        ):
            raise ExtractionProjectionError("observation_occurrence_mismatch")
        if type(row.generate_attempt) is not int or not (
            previous_attempt < row.generate_attempt <= total
        ):
            raise ExtractionProjectionError("observation_count_mismatch")
        if type(row.chat_post_attempts) is not int or row.chat_post_attempts not in (0, 1):
            raise ExtractionProjectionError("observation_chat_mismatch")
        if row.chat_post_attempts == 0 and (
            row.request_sha256 is not None
            or row.technical_code in _POST_RESPONSE_CODES
            or any(value is not None for value in row.response_metrics.model_dump().values())
        ):
            raise ExtractionProjectionError("observation_chat_mismatch")
        if row.chat_post_attempts == 1 and row.technical_code in ("request", "server_version"):
            raise ExtractionProjectionError("observation_chat_mismatch")
        rows.setdefault(scope, []).append(row)
        previous_attempt, previous_scope = row.generate_attempt, scope
        recorded_posts += row.chat_post_attempts
    if not recorded_posts <= posts <= recorded_posts + dropped:
        raise ExtractionProjectionError("observation_chat_mismatch")
    # Any remaining dropped attempt can contribute zero or one POST, independent
    # of the layout that achieves this minimum.
    if posts - recorded_posts < _minimum_missing_posts(attempts, rows, total):
        raise ExtractionProjectionError("observation_chat_mismatch")


def project_extraction_predictions(
    session: PilotSession, measured: ObservedSession | SequenceResult
) -> dict[str, object]:
    """Return JSON-ready predictions for one matching raw natural run, with no I/O."""
    planned = build_natural_turns(session)
    if isinstance(measured, ObservedSession):
        if (measured.model, measured.repeat, measured.case_id) != (
            session.model,
            session.repeat,
            session.case.case_id,
        ):
            raise ExtractionProjectionError("observed_session_mismatch")
        sequence = measured.result
    else:
        sequence = measured
    if len(sequence.turns) != len(planned):
        raise ExtractionProjectionError("turn_count_mismatch")

    turns = []
    analysis_ids: set[UUID] = set()
    attempts: AttemptScopes = {}
    for index, (plan, turn) in enumerate(zip(planned, sequence.turns, strict=True)):
        analysis = _bound_analysis(plan, turn, sequence.store)
        if analysis.metadata.analysis_id in analysis_ids:
            raise ExtractionProjectionError("duplicate_root_analysis")
        analysis_ids.add(analysis.metadata.analysis_id)
        source = analysis.input
        mentions = {item.mention_id: i for i, item in enumerate(analysis.mentions)}
        entities = {item.entity_id: i for i, item in enumerate(analysis.entities)}
        trace = turn.extraction_trace
        diagnostics = None
        evidence_mismatch = None
        extraction = None
        if trace is not None:
            attempted = _attempted_chunks(trace, source)
            diagnostics = _diagnostics(trace, source, attempted, set(mentions))
            if diagnostics is not None:
                evidence_mismatch = any(
                    item.category == "evidence_mismatch" for item in trace.rejections
                )
                if evidence_mismatch and analysis.status is AnalysisStatus.SUCCESS:
                    raise ExtractionProjectionError("trace_status_mismatch")
            extraction = tuple(_requires_chat(chunk) for chunk in attempted)
        attempts[index + 1, "extraction"] = extraction
        metrics = turn.hybrid.metrics if turn.hybrid is not None else None
        if metrics is not None and (type(metrics.calls) is not int or metrics.calls not in (0, 1)):
            raise ExtractionProjectionError("semantic_attempt_count_mismatch")
        attempts[index + 1, "semantic"] = (
            (metrics.model is not None,) if metrics is not None and metrics.calls else ()
        )
        turns.append(
            {
                "occurrence": {
                    "case_id": session.case.case_id,
                    "turn_id": session.case.turns[index].turn_id,
                    "case_index": session.case_number - 1,
                    "turn_index": index,
                    "scope": plan.scope.model_dump(mode="json"),
                },
                "text_sha256": _digest(source.text),
                "mentions": [
                    {
                        "index": mentions[item.mention_id],
                        "entity_type": _label(item.entity_type, _ENTITY_TYPES),
                        "span": _span(item.source_span, source),
                    }
                    for item in analysis.mentions
                ],
                "entities": [
                    {
                        "index": entities[item.entity_id],
                        "entity_type": _label(item.entity_type, _ENTITY_TYPES),
                        "mention_indices": [mentions[ref] for ref in item.mention_ids],
                    }
                    for item in analysis.entities
                ],
                "claims": [
                    _claim(item, source, entities)
                    for item in analysis.statements
                    if item.origin is StatementOrigin.EXTRACTED
                ],
                "unresolved": None,
                "technical": {
                    "status": analysis.status.value,
                    "complete": analysis.status is AnalysisStatus.SUCCESS,
                    "issues": [item.value for item in analysis.issues],
                },
                "evidence_mismatch": evidence_mismatch,
                "diagnostics": diagnostics,
            }
        )
    if isinstance(measured, ObservedSession):
        _bound_observations(session, measured, attempts)
    return {"schema_version": 1, "model": session.model, "repeat": session.repeat, "turns": turns}
