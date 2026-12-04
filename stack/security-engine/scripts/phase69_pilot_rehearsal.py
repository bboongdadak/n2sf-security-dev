"""Assemble the registered Phase 6.9 pilot with a caller-owned mock handler."""

import asyncio
from collections.abc import Callable
from functools import partial
from hashlib import sha256
from json import dumps
from pathlib import Path

import httpx

from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import LLMTimeoutError, OllamaSettings

from .phase69_claim_validity import build_claim_validity
from .phase69_extraction_predictions import project_extraction_predictions
from .phase69_natural_authority import (
    AUTHORITY_SHA256,
    AuthorityInputError,
    BoundNaturalAuthority,
    load_natural_authority,
)
from .phase69_natural_corpus import (
    INPUT_SHA256,
    MODELS,
    PilotSession,
    load_natural_pilot,
    registered_sessions,
)
from .phase69_natural_driver import NaturalTurn, SequenceResult, run_sequence
from .phase69_natural_metrics import session_metrics
from .phase69_natural_policy import build_natural_risk_setup
from .phase69_natural_replay import build_natural_turns
from .phase69_natural_session import MAX_EXTRACTION_CALLS, ObservedSession
from .phase69_ollama_observer import OllamaObserver, OllamaResponseMetrics
from .phase69_registry_authority import registry_authority
from .phase69_run_artifacts import (
    FailureCode,
    JournalError,
    ModelTiming,
    RunDescriptor,
    RunJournal,
    RunVerification,
    verify_run,
)

type GraphFlowProjector = Callable[[SequenceResult, tuple[NaturalTurn, ...]], dict[str, object]]

_MOCK_REHEARSAL = "mock_rehearsal"

# The journal validates these before touching the active record. Filesystem and journal
# state errors must propagate, including errors during publication.
_INVALID_RESULT = {
    "invalid_artifact_json",
    "invalid_projection_value",
    "invalid_session_result",
    "projection_integer_limit",
    "projection_limit",
    "result_size_limit",
    "unsafe_projection_field",
    "unsafe_projection_value",
}


def _authority_for(
    session: PilotSession, turns: tuple[NaturalTurn, ...]
) -> BoundNaturalAuthority | None:
    try:
        return load_natural_authority(session, turns=turns)
    except AuthorityInputError as exc:
        if exc.code != "authority_case_mismatch":
            raise
        return None


def _graph_flow(
    project: GraphFlowProjector, sequence: SequenceResult, plan: tuple[NaturalTurn, ...]
) -> dict[str, object]:
    supplied = project(sequence, plan)
    rows = supplied.get("turns")
    version = supplied.get("schema_version")
    if type(version) is not int or version != 1 or type(rows) is not list or len(rows) != len(plan):
        raise ValueError("graph_flow_plan_mismatch")

    verified = []
    for index, (row, turn, result) in enumerate(zip(rows, plan, sequence.turns, strict=True)):
        # Scope digest is part of the documented graph/Flow v1 occurrence format.
        scope = turn.scope
        scope_key = (
            "scope",
            scope.organization_id,
            scope.principal_id,
            scope.session_id,
            scope.recipient_scope_id,
        )
        encoded_scope = dumps(scope_key, ensure_ascii=False, separators=(",", ":")).encode()
        analysis = result.pending.analysis
        assert analysis is not None
        occurrence = {
            "turn_index": index,
            "operation_id": str(turn.operation_id),
            "event_id": str(turn.stage_event_id),
            "input_id": str(turn.input.input_id),
            "analysis_id": str(analysis.metadata.analysis_id),
            "scope_digest": sha256(b"n2sf/graph-flow/v1\0" + encoded_scope).hexdigest(),
        }
        flow = (
            {
                "decision": result.flow.decision.value,
                "reason": result.flow.reason.value,
                "risk": result.flow.risk.value,
            }
            if result.flow is not None
            else None
        )
        coverage = result.candidates.coverage.value
        if (
            row["occurrence"] != occurrence
            or row["flow"] != flow
            or row["graph"]["candidates"]["coverage"] != coverage
        ):
            raise ValueError("graph_flow_plan_mismatch")
        verified.append(
            {
                "occurrence": occurrence,
                "graph": {"candidates": {"coverage": coverage}},
                "flow": flow,
            }
        )
    return {"schema_version": 1, "turns": verified}


def _has_complete_observations(timing: ModelTiming) -> bool:
    return (
        timing.dropped_observations == 0
        and timing.generate_attempts == len(timing.observations)
        and timing.chat_post_attempts == sum(row.chat_post_attempts for row in timing.observations)
        and all(
            row.generate_attempt == index
            and row.chat_post_attempts == int(row.request_sha256 is not None)
            for index, row in enumerate(timing.observations, start=1)
        )
    )


async def _run_session(
    session: PilotSession,
    plan: tuple[NaturalTurn, ...],
    authority: BoundNaturalAuthority | None,
    transport: httpx.MockTransport,
    graph_flow_projector: GraphFlowProjector | None,
) -> tuple[dict[str, object] | None, ModelTiming, FailureCode | None]:
    timing = ModelTiming(measurement_source=_MOCK_REHEARSAL)
    try:
        risk = build_natural_risk_setup(session.case, authority=authority)
        observer = OllamaObserver(
            OllamaSettings(model=session.model), case_ref=session.case_number, transport=transport
        )
    except Exception:
        return None, timing, "setup_failed"

    sequence = None
    failure: FailureCode | None = None
    try:
        async with observer:
            sequence = await run_sequence(
                plan,
                analyzer=InformationAnalyzer(observer, max_llm_calls=MAX_EXTRACTION_CALLS),
                semantic_client=observer,
                context_provider=lambda pending, history: (
                    registry_authority(session.case, pending, history),
                    (),
                ),
                claim_validity_provider=partial(build_claim_validity, authority),
                risk=risk,
                on_stage=lambda turn, stage: observer.set_scope(turn_ref=turn, stage=stage),
            )
    except (TimeoutError, LLMTimeoutError):
        failure = "timeout"
    except Exception:
        failure = "session_failed"

    try:
        generate_attempts = observer.generate_attempts
        chat_post_attempts = observer.chat_post_attempts
        dropped_observations = observer.dropped_records
        timing = ModelTiming(
            measurement_source=_MOCK_REHEARSAL,
            generate_attempts=generate_attempts,
            chat_post_attempts=chat_post_attempts,
            dropped_observations=dropped_observations,
        )
        null_response_metrics = OllamaResponseMetrics()
        observations = tuple(
            row.model_copy(update={"response_metrics": null_response_metrics})
            for row in observer.records
        )
        timing = ModelTiming.model_validate(
            {
                **timing.model_dump(),
                "session_elapsed_ns": sequence.elapsed_ns if sequence is not None else None,
                "observations": observations,
            },
            from_attributes=True,
        )
    except Exception:
        return None, timing, failure or "metrics_failed"

    if not _has_complete_observations(timing):
        return None, timing, failure or "metrics_failed"
    codes = {row.technical_code for row in timing.observations if row.technical_code is not None}
    if failure is None and codes:
        failure = (
            "timeout" if any(code.startswith("timeout") for code in codes) else "session_failed"
        )
    if failure is not None:
        return None, timing, failure

    if sequence is None or timing.session_elapsed_ns is None:
        return None, timing, "metrics_failed"
    observed = ObservedSession(
        result=sequence,
        model=session.model,
        repeat=session.repeat,
        case_id=session.case.case_id,
        observations=observations,
        generate_attempts=generate_attempts,
        chat_post_attempts=chat_post_attempts,
        dropped_observations=dropped_observations,
    )
    try:
        turn_metrics = session_metrics(observed)["turns"]
    except Exception:
        return None, timing, "metrics_failed"
    try:
        extraction = project_extraction_predictions(session, observed)
        graph_flow = (
            _graph_flow(graph_flow_projector, sequence, plan)
            if graph_flow_projector is not None
            else None
        )
    except Exception:
        return None, timing, "projection_failed"
    return (
        {
            "mode": _MOCK_REHEARSAL,
            "extraction": extraction,
            "graph_flow": graph_flow,
            "turn_metrics": turn_metrics,
        },
        timing,
        None,
    )


async def run_pilot_rehearsal(
    directory: Path,
    *,
    expected: RunDescriptor,
    actual: RunDescriptor,
    transport: httpx.MockTransport,
    graph_flow_projector: GraphFlowProjector | None = None,
) -> RunVerification:
    """Run serial mock sessions into a fresh local journal using independent descriptor pins."""
    if type(transport) is not httpx.MockTransport:
        raise TypeError("an explicit httpx.MockTransport is required")
    expected = RunDescriptor.model_validate(expected)
    actual = RunDescriptor.model_validate(actual)
    if expected != actual:
        raise JournalError("descriptor_mismatch")
    if (actual.corpus_sha256, actual.authority_sha256, actual.models) != (
        INPUT_SHA256,
        AUTHORITY_SHA256,
        MODELS,
    ):
        raise JournalError("registered_descriptor_mismatch")

    sessions = tuple(registered_sessions(load_natural_pilot()))
    if tuple(
        (key.model, key.repeat, key.case_ref, key.case_id) for key in actual.sessions
    ) != tuple(
        (session.model, session.repeat, session.case_number, session.case.case_id)
        for session in sessions
    ):
        raise JournalError("registered_session_order_mismatch")
    plans = tuple(build_natural_turns(session) for session in sessions)
    authorities = tuple(
        _authority_for(session, plan) for session, plan in zip(sessions, plans, strict=True)
    )

    journal = RunJournal(directory, expected=expected, actual=actual)
    for key, session, plan, authority in zip(
        actual.sessions, sessions, plans, authorities, strict=True
    ):
        journal.start(key)
        projection, timing, failure = await _run_session(
            session, plan, authority, transport, graph_flow_projector
        )
        # A synchronous mock handler can complete without yielding to a pending cancellation.
        await asyncio.sleep(0)
        if failure is not None:
            journal.finish(key, timing=timing, technical_code=failure)
            continue
        try:
            journal.finish(key, projection=projection, timing=timing)
        except JournalError as exc:
            if str(exc) not in _INVALID_RESULT:
                raise
            journal.finish(key, timing=timing, technical_code="projection_failed")
    journal.publish()
    return verify_run(directory, expected=expected)
