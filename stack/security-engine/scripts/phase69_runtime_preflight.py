"""Compare pinned Phase 6.9 metadata and check synthetic call evidence offline."""

import argparse
import json
import os
import re
import stat
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
from math import ceil
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, Field, model_validator

from security_engine.core.models.base import BaseSchema

from .phase69_run_artifacts import Count, Digest, Identifier, ModelTiming, RunDescriptor, SessionKey

_MAX_BYTES = 64 * 1024
_MAX_CALLS = 12  # Four turns, each with at most two extraction and one semantic call.
_NS_PER_SECOND = 1_000_000_000
_GENERATION_RESPONSE_CODES = ("generation_interrupted", "response_json", "response_schema")
type Version = Annotated[int, Field(ge=1, le=1)]
type TimeoutMs = Annotated[int, Field(gt=0, le=600_000)]
type CallIndex = Annotated[int, Field(ge=1, le=_MAX_CALLS)]


class PreflightError(ValueError):
    """A fixed reason code safe to return without input values."""


def _disabled(value: bool) -> bool:
    if value:
        raise ValueError("must be disabled")
    return value


type Disabled = Annotated[bool, AfterValidator(_disabled)]


def _bare_tag(value: str) -> str:
    if value.lower().endswith((":local", ":cloud", "-cloud")):
        raise ValueError("model source selectors belong in runtime options")
    return value


type ModelTag = Annotated[
    str,
    Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*$", max_length=80),
    AfterValidator(_bare_tag),
]


class RunnerBuild(BaseSchema):
    git_commit: Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
    runner_sha256: Digest
    build_sha256: Digest
    dependencies_sha256: Digest


class ModelIdentity(BaseSchema):
    tag: ModelTag
    manifest_sha256: Digest


class SessionProvenance(BaseSchema):
    key: SessionKey
    input_sha256: Digest


class ComponentHashes(BaseSchema):
    extraction_prompt_sha256: Digest
    extraction_schema_sha256: Digest
    semantic_prompt_sha256: Digest
    semantic_schema_sha256: Digest
    semantic_context_sha256: Digest
    rule_registry_sha256: Digest
    effective_policy_sha256: Digest
    engine_limits_sha256: Digest


class RuntimeOptions(BaseSchema):
    # Wire settings of the inspected Ollama adapter for 0.40.19.
    ollama_version: Literal["0.40.19"]
    ollama_build_sha256: Digest
    endpoint: Literal["http://127.0.0.1:11434"]
    transport: Literal["httpx_async_http"]
    model_source: Literal["local"]
    trust_env: Disabled
    follow_redirects: Disabled
    retries: Annotated[int, Field(ge=0, le=0)]
    http_max_connections: Version
    http_max_keepalive_connections: Version
    version_check: Literal["before_each_generate"]
    connect_timeout_ms: TimeoutMs
    read_timeout_ms: TimeoutMs
    write_timeout_ms: TimeoutMs
    pool_timeout_ms: TimeoutMs
    generate_timeout_ms: TimeoutMs
    semantic_timeout_ms: Annotated[int, Field(gt=0, le=120_000)]
    temperature: Annotated[int, Field(ge=0, le=0)]
    num_gpu: Annotated[int, Field(ge=0, le=0)]
    num_ctx: Annotated[int, Field(ge=4096, le=4096)]
    num_predict: Annotated[int, Field(ge=512, le=512)]
    stream: Disabled
    think: Disabled
    truncate: Disabled
    shift: Disabled
    tools: Literal["omitted"]
    seed: None
    keep_alive: None
    extraction_calls_per_turn: Annotated[int, Field(ge=2, le=2)]
    semantic_calls_per_turn: Version
    bind_claim_validity: bool
    compare_semantic_candidates: bool

    @model_validator(mode="after")
    def _check_http_timeouts(self) -> Self:
        if self.read_timeout_ms != self.write_timeout_ms or (
            self.read_timeout_ms != self.pool_timeout_ms
        ):
            raise ValueError("write and pool timeouts must match the read timeout")
        return self


class RuntimeSettings(BaseSchema):
    schema_version: Version
    runner: RunnerBuild
    corpus_sha256: Digest
    authority_sha256: Digest
    models: tuple[ModelIdentity, ModelIdentity]
    sessions: Annotated[tuple[SessionProvenance, ...], Field(min_length=16, max_length=16)]
    components: ComponentHashes
    runtime: RuntimeOptions


class EffectiveCapture(BaseSchema):
    schema_version: Version
    origin: Literal["synthetic_effective_capture"]
    instance_sha256: Digest
    settings: RuntimeSettings


class Lease(BaseSchema):
    lease_sha256: Digest
    instance_sha256: Digest
    acquired_ns: Count
    released_ns: Count


class Snapshot(BaseSchema):
    observed_ns: Count
    state: Literal["absent", "resident", "unknown", "failed"]
    model_sha256: Digest
    residency_epoch: Digest | None


class CallBoundary(BaseSchema):
    session_id: Identifier
    generate_attempt: CallIndex
    turn_ref: Annotated[int, Field(ge=1, le=4)]
    stage: Literal["extraction", "semantic"]
    request_sha256: Digest
    model: ModelTag
    model_sha256: Digest
    lease_sha256: Digest
    lease_dispatch: CallIndex
    before: Snapshot | None
    before_valid_until_ns: Count | None
    dispatched_ns: Count
    finished_ns: Count
    after: Snapshot | None


class SessionEvidence(BaseSchema):
    schema_version: Version
    origin: Literal["synthetic_boundary_capture", "mock_rehearsal"]
    effective_capture_sha256: Digest
    session_id: Identifier
    lease: Lease | None
    timing: ModelTiming
    boundaries: Annotated[tuple[CallBoundary | None, ...], Field(max_length=_MAX_CALLS)]


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _validate[T: BaseSchema](model: type[T], raw: bytes, reason: str) -> T:
    try:
        # Decode separately to reject duplicate keys and non-UTF-8 JSON before Pydantic.
        json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        return model.model_validate_json(raw)
    except (ValueError, RecursionError):
        raise PreflightError(reason) from None


def _canonical(settings: RuntimeSettings) -> bytes:
    return json.dumps(
        settings.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def _read(path: Path, label: str) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise PreflightError(f"{label}_unavailable")
            raw = stream.read(_MAX_BYTES + 1)
    except (OSError, ValueError):
        raise PreflightError(f"{label}_unavailable") from None
    if len(raw) > _MAX_BYTES:
        raise PreflightError(f"{label}_too_large")
    return raw


def _verify_pin(raw: bytes, pin: str, label: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise PreflightError(f"{label}_pin_invalid")
    if sha256(raw).hexdigest() != pin:
        raise PreflightError(f"{label}_pin_mismatch")


def _check_settings(
    descriptor: RunDescriptor, approved: bytes, effective: EffectiveCapture
) -> RuntimeSettings:
    settings = _validate(RuntimeSettings, approved, "approved_settings_invalid")
    if _canonical(settings) != approved:
        raise PreflightError("approved_settings_not_canonical")
    if "schema_version" not in descriptor.model_fields_set:
        raise PreflightError("descriptor_invalid")
    if descriptor.settings_sha256 != sha256(approved).hexdigest():
        raise PreflightError("descriptor_settings_mismatch")
    if (descriptor.corpus_sha256, descriptor.authority_sha256) != (
        settings.corpus_sha256,
        settings.authority_sha256,
    ):
        raise PreflightError("descriptor_inputs_mismatch")
    if descriptor.models != tuple(model.tag for model in settings.models):
        raise PreflightError("descriptor_models_mismatch")
    if len({tag.casefold() for tag in descriptor.models}) != len(settings.models):
        raise PreflightError("model_tags_ambiguous")
    if len({model.manifest_sha256 for model in settings.models}) != len(settings.models):
        raise PreflightError("model_digests_not_distinct")
    if descriptor.sessions != tuple(session.key for session in settings.sessions):
        raise PreflightError("descriptor_sessions_mismatch")
    forward = [(tag, case_ref) for tag in descriptor.models for case_ref in range(1, 5)]
    schedule = [(1, *item) for item in forward] + [(2, *item) for item in reversed(forward)]
    if [(key.repeat, key.model, key.case_ref) for key in descriptor.sessions] != schedule:
        raise PreflightError("registered_order_mismatch")
    planned_inputs = {(item.key.case_ref, item.input_sha256) for item in settings.sessions}
    if len(planned_inputs) != 4 or len({digest for _, digest in planned_inputs}) != 4:
        raise PreflightError("session_inputs_inconsistent")
    if _canonical(effective.settings) != approved:
        raise PreflightError("effective_settings_mismatch")
    return settings


def _check_timing(evidence: SessionEvidence, key: SessionKey) -> None:
    timing = evidence.timing
    records = timing.observations
    if (
        "observations" not in timing.model_fields_set
        or timing.generate_attempts != len(records)
        or timing.dropped_observations != 0
        or len(records) != len(evidence.boundaries)
        or timing.chat_post_attempts != sum(call.chat_post_attempts for call in records)
    ):
        raise PreflightError("incomplete_timing")
    scopes = [(call.turn_ref, call.stage) for call in records]
    if scopes != sorted(scopes) or any(
        count > (2 if stage == "extraction" else 1) for (_, stage), count in Counter(scopes).items()
    ):
        raise PreflightError("invalid_call_order")
    for index, (call, boundary) in enumerate(zip(records, evidence.boundaries, strict=True), 1):
        if call.generate_attempt != index or call.case_ref != key.case_ref:
            raise PreflightError("call_scope_mismatch")
        if call.chat_post_attempts == 0:
            if (
                call.request_sha256 is not None
                or boundary is not None
                or call.technical_code is None
                or call.technical_code in _GENERATION_RESPONSE_CODES
                or call.response_metrics.model_dump(exclude_none=True)
            ):
                raise PreflightError("unexpected_post_evidence")
        elif call.chat_post_attempts != 1:
            raise PreflightError("invalid_post_count")


def _call_window_issues(
    boundaries: tuple[CallBoundary | None, ...],
) -> tuple[set[int], set[int]]:
    windows = []
    for index, boundary in enumerate(boundaries):
        if boundary is None:
            continue
        start, end = boundary.dispatched_ns, boundary.finished_ns
        if boundary.before is not None:
            start = min(start, boundary.before.observed_ns)
        if boundary.after is not None:
            end = max(end, boundary.after.observed_ns)
        if start <= end:
            windows.append((start, end, index))
    windows.sort()

    overlaps = set()
    furthest_end = furthest_index = -1
    for start, end, index in windows:
        # Any other earlier window that reaches this start has already met the furthest window.
        if start <= furthest_end:
            overlaps.update((furthest_index, index))
        if end > furthest_end:
            furthest_end, furthest_index = end, index

    # Check input order among the remaining, distinguishable windows.
    isolated = [index for _, _, index in windows if index not in overlaps]
    out_of_order = set()
    largest_index = -1
    for index in isolated:
        if index < largest_index:
            out_of_order.add(index)
        largest_index = max(largest_index, index)
    smallest_index = len(boundaries)
    for index in reversed(isolated):
        if index > smallest_index:
            out_of_order.add(index)
        smallest_index = min(smallest_index, index)
    return overlaps, out_of_order


def _bound_calls(
    evidence: SessionEvidence, key: SessionKey, model: ModelIdentity
) -> tuple[dict[int, CallBoundary], dict[int, str]]:
    scoped = {}
    issues = {}
    for index, (call, boundary) in enumerate(
        zip(evidence.timing.observations, evidence.boundaries, strict=True)
    ):
        if call.chat_post_attempts == 0:
            continue
        if call.request_sha256 is None or boundary is None:
            issues[index] = "missing_call_boundary"
        elif (
            boundary.session_id != key.session_id
            or boundary.generate_attempt != call.generate_attempt
            or boundary.turn_ref != call.turn_ref
            or boundary.stage != call.stage
            or boundary.request_sha256 != call.request_sha256
        ):
            issues[index] = "call_boundary_mismatch"
        elif boundary.model != model.tag:
            issues[index] = "call_model_mismatch"
        elif evidence.lease is None or boundary.lease_sha256 != evidence.lease.lease_sha256:
            issues[index] = "lease_unverified"
        else:
            scoped[index] = boundary
            if boundary.model_sha256 != model.manifest_sha256:
                issues[index] = "call_model_mismatch"
            elif call.technical_code is not None:
                issues[index] = "call_failed"
    return scoped, issues


def _check_post_durations(
    evidence: SessionEvidence,
    lease: Lease,
    boundaries: dict[int, CallBoundary],
    model: ModelIdentity,
) -> None:
    windows = []
    for index, boundary in boundaries.items():
        start, end = boundary.dispatched_ns, boundary.finished_ns
        if boundary.model_sha256 != model.manifest_sha256 or not (
            lease.acquired_ns <= start < end <= lease.released_ns
        ):
            continue
        elapsed = evidence.timing.observations[index].elapsed_seconds
        duration_ns = end - start
        # Allow floating seconds to round up to the POST's integer nanosecond resolution.
        if elapsed < duration_ns / _NS_PER_SECOND and ceil(elapsed * _NS_PER_SECOND) < duration_ns:
            raise PreflightError("call_elapsed_too_short")
        windows.append((start, end))
    if windows:
        elapsed_ns = evidence.timing.session_elapsed_ns
        if elapsed_ns is None:
            raise PreflightError("incomplete_timing")
        # The lease supplies one timebase for the POST endpoints. Compare durations only.
        if elapsed_ns < max(end for _, end in windows) - min(start for start, _ in windows):
            raise PreflightError("session_elapsed_too_short")


def _reused_residency_epochs(points: dict[int, list[tuple[int, str | None]]]) -> set[int]:
    active_epoch = None
    retired = set()
    reused = set()
    for at in sorted(points):
        readings = points[at]
        epochs = {epoch for _, epoch in readings}
        next_epoch = next(iter(epochs)) if len(epochs) == 1 else None
        if active_epoch is not None and active_epoch != next_epoch:
            retired.add(active_epoch)
        if len(epochs) > 1:
            # Simultaneous incompatible readings cannot establish an order or continuity.
            retired.update(epochs - {None})
        reused.update(index for index, epoch in readings if epoch in retired)
        active_epoch = next_epoch
    return reused


def _residency_issues(
    lease: Lease, boundaries: dict[int, CallBoundary], model: ModelIdentity
) -> tuple[set[int], set[int]]:
    observations = []
    points = defaultdict(list)
    for index, boundary in boundaries.items():
        for snapshot, valid_until in (
            (boundary.before, boundary.before_valid_until_ns),
            (boundary.after, None),
        ):
            if snapshot is None or not (
                lease.acquired_ns <= snapshot.observed_ns <= lease.released_ns
            ):
                continue
            start = snapshot.observed_ns
            if boundary.model_sha256 == snapshot.model_sha256 == model.manifest_sha256:
                epoch = snapshot.residency_epoch if snapshot.state == "resident" else None
                points[start].append((index, epoch))
            if snapshot.state not in ("absent", "resident") or (snapshot.state == "resident") != (
                snapshot.residency_epoch is not None
            ):
                continue
            end = start
            if valid_until is not None and start <= valid_until <= lease.released_ns:
                end = valid_until
            state = (snapshot.state, snapshot.residency_epoch, snapshot.model_sha256)
            observations.append((start, end, index, state))

    conflicts = set()
    for (left_start, left_end, left, left_state), (
        right_start,
        right_end,
        right,
        right_state,
    ) in combinations(observations, 2):
        if left_state != right_state and max(left_start, right_start) <= min(left_end, right_end):
            conflicts.update((left, right))
    return conflicts, _reused_residency_epochs(points)


def _residency(
    boundary: CallBoundary,
    lease: Lease,
    dispatch: int,
    previous_epoch: str | None,
    *,
    epoch_reused: bool,
) -> tuple[str, str | None, str | None]:
    before, after = boundary.before, boundary.after
    if boundary.lease_dispatch != dispatch:
        return "unknown", "lease_dispatch_mismatch", None
    if before is None or after is None:
        return "unknown", "snapshot_unavailable", None
    if not (
        lease.acquired_ns
        <= before.observed_ns
        < boundary.dispatched_ns
        < boundary.finished_ns
        < after.observed_ns
        <= lease.released_ns
    ):
        return "unknown", "invalid_boundary_time", None
    if boundary.before_valid_until_ns is None:
        return "unknown", "snapshot_unavailable", None
    if not boundary.dispatched_ns <= boundary.before_valid_until_ns <= lease.released_ns:
        return "unknown", "snapshot_expired", None
    for snapshot in (before, after):
        if snapshot.model_sha256 != boundary.model_sha256:
            return "unknown", "snapshot_model_mismatch", None
        if snapshot.state not in ("absent", "resident"):
            return "unknown", "snapshot_unavailable", None
        if (snapshot.state == "resident") != (snapshot.residency_epoch is not None):
            return "unknown", "invalid_snapshot", None
    if epoch_reused:
        return "unknown", "residency_epoch_reused", None
    if dispatch == 1 and before.state == "absent":
        return "cold", None, after.residency_epoch
    if (
        previous_epoch is not None
        and previous_epoch == before.residency_epoch == after.residency_epoch
    ):
        return "warm", None, after.residency_epoch
    return "unknown", "residency_unproven", after.residency_epoch


def _check_calls(
    settings: RuntimeSettings,
    effective: EffectiveCapture,
    effective_pin: str,
    evidence: SessionEvidence,
) -> tuple[str, list[dict[str, object]]]:
    if evidence.origin == "mock_rehearsal" or evidence.timing.measurement_source is not None:
        raise PreflightError("mock_evidence")
    if evidence.effective_capture_sha256 != effective_pin:
        raise PreflightError("evidence_capture_mismatch")
    key = next(
        (item.key for item in settings.sessions if item.key.session_id == evidence.session_id),
        None,
    )
    if key is None:
        raise PreflightError("unknown_session")
    lease = evidence.lease
    if lease is not None and lease.instance_sha256 != effective.instance_sha256:
        raise PreflightError("lease_instance_mismatch")
    _check_timing(evidence, key)
    model = next(item for item in settings.models if item.tag == key.model)
    scoped, boundary_issues = _bound_calls(evidence, key, model)
    conflicts, reused_epochs = set(), set()
    if lease is not None:
        _check_post_durations(evidence, lease, scoped, model)
        conflicts, reused_epochs = _residency_issues(lease, scoped, model)
    overlaps, out_of_order = _call_window_issues(evidence.boundaries)
    dispatch = 0
    previous_epoch = None
    results = []
    for index, call in enumerate(evidence.timing.observations):
        reason = None
        if call.chat_post_attempts == 0:
            residency = metrics = "not_applicable"
        else:
            dispatch += 1
            values = call.response_metrics.model_dump(exclude={"cached_input_tokens"})
            metrics = (
                "complete" if all(value is not None for value in values.values()) else "incomplete"
            )
            residency = "unknown"
            if index in conflicts:
                reason = "conflicting_residency_observations"
            elif index in overlaps:
                reason = "overlapping_call_boundaries"
            elif index in out_of_order:
                reason = "call_boundaries_out_of_order"
            else:
                reason = boundary_issues.get(index)
            if reason is None:
                assert lease is not None
                residency, reason, previous_epoch = _residency(
                    scoped[index],
                    lease,
                    dispatch,
                    previous_epoch,
                    epoch_reused=index in reused_epochs,
                )
            else:
                previous_epoch = None
        results.append(
            {
                "generate_attempt": index + 1,
                "residency": residency,
                "metrics": metrics,
                "reason": reason,
            }
        )
    if any(item["residency"] == "unknown" or item["metrics"] == "incomplete" for item in results):
        return "incomplete", results
    return ("consistent" if dispatch else "not_applicable"), results


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise PreflightError("invalid_arguments")


def _run(args: argparse.Namespace) -> dict[str, object]:
    if (args.evidence is None) != (args.evidence_sha256 is None):
        raise PreflightError("evidence_arguments_incomplete")
    approved = _read(args.approved_settings, "approved_settings")
    _verify_pin(approved, args.approved_sha256, "approved_settings")
    captured = _read(args.effective_capture, "effective_capture")
    _verify_pin(captured, args.effective_sha256, "effective_capture")
    descriptor = _validate(
        RunDescriptor, _read(args.descriptor, "descriptor"), "descriptor_invalid"
    )
    effective = _validate(EffectiveCapture, captured, "effective_capture_invalid")
    settings = _check_settings(descriptor, approved, effective)
    report = {"status": "matched", "call_check": "not_checked"}
    if args.evidence is not None:
        raw = _read(args.evidence, "evidence")
        _verify_pin(raw, args.evidence_sha256, "evidence")
        evidence = _validate(SessionEvidence, raw, "evidence_invalid")
        check, calls = _check_calls(settings, effective, args.effective_sha256, evidence)
        return {**report, "call_check": check, "calls": calls}
    return report


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--descriptor", type=Path, required=True)
    parser.add_argument("--approved-settings", type=Path, required=True)
    parser.add_argument("--approved-sha256", required=True)
    parser.add_argument("--effective-capture", type=Path, required=True)
    parser.add_argument("--effective-sha256", required=True)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--evidence-sha256")
    try:
        report = _run(parser.parse_args(argv))
    except PreflightError as error:
        report = {"status": "rejected", "reason": str(error)}
    print(json.dumps({**report, "formal_run_authorized": False}, sort_keys=True))
    return int(report["status"] == "rejected" or report.get("call_check") == "incomplete")


if __name__ == "__main__":
    raise SystemExit(main())
