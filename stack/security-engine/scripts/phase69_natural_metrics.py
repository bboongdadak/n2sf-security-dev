"""Project Phase 6.9 timing and coverage without serializing source or proof payloads."""

from collections import Counter
from collections.abc import Iterable
from math import ceil

from .phase69_natural_corpus import MODELS, PilotInputError
from .phase69_natural_session import ObservedSession
from .phase69_ollama_observer import OllamaObservation

_OBSERVATION_FIELDS = {
    "case_ref": True,
    "turn_ref": True,
    "stage": True,
    "generate_attempt": True,
    "chat_post_attempts": True,
    "request_sha256": True,
    "elapsed_seconds": True,
    "technical_code": True,
    "response_metrics": {
        "input_tokens",
        "cached_input_tokens",
        "output_tokens",
        "total_duration_ns",
        "load_duration_ns",
        "prompt_eval_duration_ns",
        "eval_duration_ns",
    },
}


def _latency(values: Iterable[int]) -> dict[str, int | None]:
    ordered = sorted(values)
    count = len(ordered)
    return {
        "count": count,
        "p50_ns": ordered[ceil(count * 0.50) - 1] if count else None,
        "p95_ns": ordered[ceil(count * 0.95) - 1] if count else None,
    }


def session_metrics(session: ObservedSession) -> dict[str, object]:
    """Return explicit measurement fields, without the in-memory sequence or any text."""
    turns = []
    for index, turn in enumerate(session.result.turns, start=1):
        assert turn.pending.analysis is not None
        measured = turn.latencies
        turns.append(
            {
                "turn_ref": index,
                "extraction_status": turn.pending.analysis.status.value,
                "extraction_issue_count": len(turn.pending.analysis.issues),
                "history_confirmed_count": len(turn.history_before.confirmed),
                "history_unknown_count": len(turn.history_before.delivery_unknown),
                "inference_coverage": turn.hybrid.coverage.value if turn.hybrid else None,
                "rule_conclusions_confirmed": len(turn.rules.confirmed),
                "rule_conclusions_potential": len(turn.rules.potential),
                "risk_coverage": turn.assessment.coverage.value if turn.assessment else None,
                "required_risk_gap_count": (
                    sum(gap.required for gap in turn.assessment.gaps) if turn.assessment else None
                ),
                "flow_decision": turn.flow.decision.value if turn.flow else None,
                "flow_reason": turn.flow.reason.value if turn.flow else None,
                "observed_state": turn.receipt.state.value,
                "input_to_flow_ns": measured.before_outcome_ns if turn.flow else None,
                "analysis_ns": measured.analysis_ns,
                "stage_ns": measured.stage_ns,
                "history_query_ns": measured.history_query_ns,
                "authority_ns": measured.authority_ns,
                "graph_build_ns": measured.graph_build_ns,
                "diagnostic_candidate_query_ns": measured.diagnostic_candidate_query_ns,
                "hybrid_candidate_query_ns": measured.hybrid_candidate_query_ns,
                "inference_ns": measured.inference_ns,
                "evidence_preparation_ns": measured.evidence_preparation_ns,
                "risk_ns": measured.risk_ns,
                "flow_ns": measured.flow_ns,
                "outcome_write_ns": measured.outcome_write_ns,
            }
        )
        if turn.claim_validity_annotation_count is not None:
            turns[-1]["claim_validity"] = {
                "preparation_ns": measured.claim_validity_preparation_ns,
                "annotation_count": turn.claim_validity_annotation_count,
                "gaps": {reason.value: count for reason, count in turn.claim_validity_gaps},
            }
        comparison = turn.candidate_comparison
        if turn.candidate_comparison_error is not None:
            turns[-1]["candidate_comparison"] = {
                "status": "failed",
                "elapsed_ns": measured.comparison_ns,
                "incremental_model_calls": 0,
                "issues": [turn.candidate_comparison_error],
            }
        elif comparison is not None:
            turns[-1]["candidate_comparison"] = {
                "elapsed_ns": measured.comparison_ns,
                "incremental_model_calls": comparison.metrics.calls,
                "coverage": comparison.coverage.value,
                "issues": [issue.value for issue in comparison.issues],
                "graph_search_issues": [issue.value for issue in comparison.graph_search_issues],
                "rule_coverage": comparison.rules.coverage.value,
                "rule_issues": [issue.value for issue in comparison.rules.issues],
                "selected_candidates": comparison.selected_candidates,
                "selected_claims": comparison.selected_claims,
                "proposals": len(comparison.response.proposals),
                "matches": len(comparison.matches),
                "hypotheses": len(comparison.hypotheses),
                "counterevidence": len(comparison.counterevidence),
                "rejected": len(comparison.rejected),
                "proposal_limit_reached": comparison.proposal_limit_reached,
                "output_limit_reached": comparison.output_limit_reached,
            }
    return {
        "model": session.model,
        "repeat": session.repeat,
        "case_id": session.case_id,
        "session_elapsed_ns": session.result.elapsed_ns,
        "generate_attempts": session.generate_attempts,
        "chat_post_attempts": session.chat_post_attempts,
        "dropped_observations": session.dropped_observations,
        "turns": turns,
        "observations": [
            item.model_dump(mode="json", include=_OBSERVATION_FIELDS)
            for item in session.observations
        ],
    }


def _tokens(calls: tuple[OllamaObservation, ...], field: str) -> dict[str, int | None]:
    observed = [
        value for item in calls if (value := getattr(item.response_metrics, field)) is not None
    ]
    return {"measured_calls": len(observed), "sum": sum(observed) if observed else None}


def aggregate_metrics(sessions: Iterable[ObservedSession]) -> dict[str, object]:
    """Report nearest-rank turn percentiles and preserve technical/telemetry missingness."""
    runs = tuple(sessions)
    keys = {(run.model, run.repeat, run.case_id) for run in runs}
    if len(keys) != len(runs) or any(model not in MODELS for model, _, _ in keys):
        raise PilotInputError("invalid_metric_run_identity")
    summary = {}
    for model in MODELS:
        selected = tuple(run for run in runs if run.model == model)
        turns = tuple(turn for run in selected for turn in run.result.turns)
        calls = tuple(call for run in selected for call in run.observations)
        costs = {}
        for stage in ("extraction", "semantic"):
            observed = tuple(call for call in calls if call.stage == stage)
            costs[stage] = {
                "recorded_observations": len(observed),
                "recorded_chat_post_attempts": sum(call.chat_post_attempts for call in observed),
                "technical_codes": dict(
                    Counter(call.technical_code for call in observed if call.technical_code)
                ),
                "input_tokens": _tokens(observed, "input_tokens"),
                "output_tokens": _tokens(observed, "output_tokens"),
            }
        summary[model] = {
            "sessions": len(selected),
            "turns": len(turns),
            "sessions_elapsed": _latency(run.result.elapsed_ns for run in selected),
            "input_to_flow": _latency(
                turn.latencies.before_outcome_ns for turn in turns if turn.flow is not None
            ),
            "with_missing_flow": sum(turn.flow is None for turn in turns),
            "flow_decisions": dict(
                Counter(turn.flow.decision.value for turn in turns if turn.flow)
            ),
            "observed_states": dict(Counter(turn.receipt.state.value for turn in turns)),
            "generate_attempts": sum(run.generate_attempts for run in selected),
            "chat_post_attempts": sum(run.chat_post_attempts for run in selected),
            "dropped_observations": sum(run.dropped_observations for run in selected),
            "stages": costs,
        }
        validity_turns = tuple(
            turn for turn in turns if turn.claim_validity_annotation_count is not None
        )
        if validity_turns:
            gaps: Counter[str] = Counter()
            for turn in validity_turns:
                for reason, count in turn.claim_validity_gaps:
                    gaps[reason.value] += count
            summary[model]["claim_validity"] = {
                "turns": len(validity_turns),
                "preparation": _latency(
                    elapsed
                    for turn in validity_turns
                    if (elapsed := turn.latencies.claim_validity_preparation_ns) is not None
                ),
                "annotation_count": sum(
                    turn.claim_validity_annotation_count or 0 for turn in validity_turns
                ),
                "gaps": dict(gaps),
            }
        comparisons = tuple(
            turn.candidate_comparison for turn in turns if turn.candidate_comparison is not None
        )
        comparison_errors = Counter(
            turn.candidate_comparison_error
            for turn in turns
            if turn.candidate_comparison_error is not None
        )
        if comparisons or comparison_errors:
            failed_turns = sum(comparison_errors.values())
            issues = Counter(issue.value for item in comparisons for issue in item.issues)
            issues.update(comparison_errors)
            summary[model]["candidate_comparison"] = {
                "turns": len(comparisons) + failed_turns,
                "elapsed": _latency(
                    elapsed
                    for turn in turns
                    if (elapsed := turn.latencies.comparison_ns) is not None
                ),
                "incremental_model_calls": sum(item.metrics.calls for item in comparisons),
                "coverage": dict(Counter(item.coverage.value for item in comparisons)),
                "issues": dict(issues),
            }
            if failed_turns:
                summary[model]["candidate_comparison"]["failed_turns"] = failed_turns
    return {"percentile_method": "nearest_rank", "models": summary}
