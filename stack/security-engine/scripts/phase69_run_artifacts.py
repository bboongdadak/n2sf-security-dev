"""Synchronous, single-writer journal for one registered local study run."""

import json
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
from math import isfinite
from pathlib import Path
from threading import Lock
from types import MappingProxyType
from typing import Annotated, Literal
from weakref import finalize

from pydantic import Field, ValidationError, model_validator

from security_engine.core.models.base import BaseSchema

_SESSION_COUNT = 16
_METADATA_BYTES = 16 * 1024
_RESULT_BYTES = 512 * 1024
_DESCRIPTOR = "descriptor.json"
_MANIFEST = "manifest.json"
_PENDING = ".manifest.pending"
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_ATOM = r"[A-Za-z0-9][A-Za-z0-9_.:@+/#-]{0,127}"
_SHA256 = r"[0-9a-f]{64}"
_RAW_FIELDS = {
    "content",
    "exception",
    "gold",
    "message",
    "messages",
    "original_text",
    "passage",
    "prompt",
    "prompts",
    "raw",
    "raw_input",
    "raw_output",
    "raw_prompt",
    "raw_response",
    "response_body",
    "snippet",
    "source_text",
    "stack_trace",
    "text",
    "traceback",
}

type Identifier = Annotated[str, Field(pattern=f"^{_ATOM}$")]
type Digest = Annotated[str, Field(pattern=f"^{_SHA256}$")]
type Count = Annotated[int, Field(ge=0, le=2**63 - 1)]
type StudyCase = Annotated[int, Field(ge=1, le=4)]
type FailureCode = Literal[
    "cancelled", "setup_failed", "session_failed", "timeout", "projection_failed", "metrics_failed"
]
type CallCode = Literal[
    "cancelled",
    "configuration",
    "connection",
    "generation_interrupted",
    "http",
    "llm_error",
    "request",
    "response",
    "response_envelope",
    "response_json",
    "response_schema",
    "server_version",
    "timeout",
    "timeout_connect",
    "timeout_pool",
    "timeout_read",
    "timeout_total",
    "timeout_write",
    "transport",
    "unexpected_error",
]


class JournalError(ValueError):
    """A run artifact could not be accepted or verified."""


class SessionKey(BaseSchema):
    session_id: Identifier
    model: Identifier
    repeat: Annotated[int, Field(ge=1, le=2)]
    case_id: Identifier
    case_ref: StudyCase


class RunDescriptor(BaseSchema):
    schema_version: Annotated[int, Field(ge=1, le=1)] = 1
    corpus_sha256: Digest
    authority_sha256: Digest
    settings_sha256: Digest
    models: tuple[Identifier, Identifier]
    sessions: Annotated[
        tuple[SessionKey, ...], Field(min_length=_SESSION_COUNT, max_length=_SESSION_COUNT)
    ]

    @model_validator(mode="after")
    def _validate_plan(self) -> "RunDescriptor":
        case_refs = {item.case_id: item.case_ref for item in self.sessions}
        expected = {
            (model, repeat, case_id, case_ref)
            for model in self.models
            for repeat in (1, 2)
            for case_id, case_ref in case_refs.items()
        }
        actual = {(item.model, item.repeat, item.case_id, item.case_ref) for item in self.sessions}
        if (
            len(case_refs) != 4
            or len(set(case_refs.values())) != 4
            or len({item.session_id for item in self.sessions}) != _SESSION_COUNT
            or tuple(dict.fromkeys(item.model for item in self.sessions)) != self.models
            or len(expected) != _SESSION_COUNT
            or actual != expected
        ):
            raise ValueError("invalid_registered_plan")
        return self


class _ResponseTiming(BaseSchema):
    input_tokens: Count | None = None
    cached_input_tokens: Count | None = None
    output_tokens: Count | None = None
    total_duration_ns: Count | None = None
    load_duration_ns: Count | None = None
    prompt_eval_duration_ns: Count | None = None
    eval_duration_ns: Count | None = None


class _CallTiming(BaseSchema):
    case_ref: StudyCase
    turn_ref: StudyCase
    stage: Literal["extraction", "semantic"]
    generate_attempt: Annotated[int, Field(ge=1, le=2**63 - 1)]
    chat_post_attempts: Count
    request_sha256: Digest | None
    elapsed_seconds: Annotated[float, Field(ge=0)]
    technical_code: CallCode | None
    response_metrics: _ResponseTiming


class ModelTiming(BaseSchema):
    """The model timing subset of the existing session metrics projection."""

    measurement_source: Literal["mock_rehearsal"] | None = Field(
        default=None, exclude_if=lambda source: source is None
    )
    session_elapsed_ns: Count | None = None
    generate_attempts: Count | None = None
    chat_post_attempts: Count | None = None
    dropped_observations: Count | None = None
    observations: Annotated[tuple[_CallTiming, ...], Field(max_length=1024)] = ()


class _Result(BaseSchema):
    session: SessionKey
    start_sha256: Digest
    status: Literal["finished", "technical_failure"]
    technical_code: FailureCode | None
    projection: dict[str, object] | None
    timing: ModelTiming | None

    @model_validator(mode="after")
    def _validate_result(self) -> "_Result":
        if self.status == "finished":
            if self.technical_code is not None or self.projection is None or self.timing is None:
                raise ValueError("finished_result_requires_projection_and_timing")
            if self.timing.session_elapsed_ns is None:
                raise ValueError("finished_result_requires_elapsed_time")
        elif self.technical_code is None or self.projection is not None:
            raise ValueError("technical_failure_requires_code_and_null_projection")
        if self.timing is not None and any(
            item.case_ref != self.session.case_ref for item in self.timing.observations
        ):
            raise ValueError("timing_case_mismatch")
        return self


@dataclass(frozen=True, slots=True)
class RunVerification:
    completed: tuple[SessionKey, ...]
    unrecorded_session: SessionKey | None
    published: bool


@dataclass(frozen=True, slots=True)
class VerifiedRunResult:
    session: SessionKey
    start_sha256: Digest
    status: Literal["finished", "technical_failure"]
    technical_code: FailureCode | None
    timing: ModelTiming | None
    projection: MappingProxyType[str, object] | None = field(repr=False)

    def copy_projection(self) -> dict[str, object] | None:
        """Give the extraction scorer its expected dict/list representation."""
        if self.projection is None:
            return None
        return {key: _copy_json(value) for key, value in self.projection.items()}


def _freeze_object(value: dict[str, object]) -> MappingProxyType[str, object]:
    return MappingProxyType({key: _freeze_json(child) for key, child in value.items()})


def _freeze_json(value: object) -> object:
    if isinstance(value, dict):
        return _freeze_object(value)
    if isinstance(value, list):
        return tuple(map(_freeze_json, value))
    return value


def _copy_json(value: object) -> object:
    if isinstance(value, MappingProxyType):
        return {key: _copy_json(child) for key, child in value.items()}
    if isinstance(value, tuple):
        return list(map(_copy_json, value))
    return value


def _file_version(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


@dataclass(slots=True)
class _RunCapture:
    directory_info: os.stat_result
    observed: dict[str, os.stat_result] = field(default_factory=dict)
    results: list[VerifiedRunResult] = field(default_factory=list)

    def check_current(self, directory: Path, fd: int) -> None:
        try:
            for name, observed in self.observed.items():
                current = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if _file_version(current) != _file_version(observed):
                    raise JournalError("artifact_snapshot_changed")
        except FileNotFoundError:
            raise JournalError("artifact_snapshot_changed") from None
        if _artifact_names(fd) != self.observed.keys():
            raise JournalError("artifact_snapshot_changed")
        # Check that the original directory still owns the current publication path.
        with _directory(directory.parent) as parent_fd:
            try:
                current = os.stat(directory.name or ".", dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                raise JournalError("artifact_snapshot_changed") from None
            if _file_version(current) != _file_version(self.directory_info):
                raise JournalError("artifact_snapshot_changed")


def _check_projection(value: object) -> None:
    """Bound JSON work before encoding and allow only labels, references and scalar values."""
    budget = _RESULT_BYTES

    def visit(item: object, depth: int) -> None:
        nonlocal budget
        budget -= 1
        if depth > 24 or budget < 0:
            raise JournalError("projection_limit")
        if type(item) is dict:
            if len(item) > budget:
                raise JournalError("projection_limit")
            for key, child in item.items():
                if (
                    type(key) is not str
                    or not re.fullmatch(_ATOM, key)
                    or key.lower() in _RAW_FIELDS
                ):
                    raise JournalError("unsafe_projection_field")
                budget -= len(key) + 3
                visit(child, depth + 1)
        elif type(item) is list:
            if len(item) > budget:
                raise JournalError("projection_limit")
            for child in item:
                visit(child, depth + 1)
        elif type(item) is str:
            if not re.fullmatch(_ATOM, item):
                raise JournalError("unsafe_projection_value")
            budget -= len(item)
        elif type(item) is int:
            # Permit exact 128-bit values from the existing numeric projection.
            if item.bit_length() > 128:
                raise JournalError("projection_integer_limit")
            budget -= 40
        elif type(item) is float:
            if not isfinite(item):
                raise JournalError("invalid_artifact_json")
            budget -= 24
        elif item is not None and type(item) is not bool:
            raise JournalError("invalid_projection_value")
        if budget < 0:
            raise JournalError("projection_limit")

    visit(value, 0)


def _encode(value: object) -> bytes:
    try:
        return (
            json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        ).encode()
    except (TypeError, ValueError, RecursionError):
        raise JournalError("invalid_artifact_json") from None


def _checksum(raw: bytes) -> str:
    return sha256(raw).hexdigest()


def _record(body: object) -> bytes:
    return _encode({"record": body, "sha256": _checksum(_encode(body))})


def _decode_record(raw: bytes) -> object:
    try:
        body = json.loads(raw)["record"]
    except (KeyError, TypeError, ValueError, RecursionError):
        raise JournalError("invalid_artifact_record") from None
    if _record(body) != raw:
        raise JournalError("artifact_record_checksum_or_encoding")
    return body


@contextmanager
def _directory(path: Path, *, parent_fd: int | None = None) -> Iterator[int]:
    path = Path(path)
    if parent_fd is None:
        path = path.absolute()
    first, *rest = path.parts
    try:
        fd = os.open(first, _DIRECTORY_FLAGS, dir_fd=parent_fd)
        try:
            for part in rest:
                child_fd = os.open(part, _DIRECTORY_FLAGS, dir_fd=fd)
                previous_fd, fd = fd, child_fd
                os.close(previous_fd)
            yield fd
        finally:
            os.close(fd)
    except OSError:
        raise JournalError("artifact_filesystem_error") from None


def _read(
    fd: int, name: str, limit: int, *, observed: dict[str, os.stat_result] | None = None
) -> bytes:
    file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(file_fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise JournalError("invalid_artifact_file")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise JournalError("artifact_size_limit")
    if observed is not None:
        observed[name] = info
    return raw


def _write(fd: int, name: str, raw: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(name, flags, 0o400, dir_fd=fd), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(fd)


def _name(index: int, event: str) -> str:
    return f"{index + 1:02d}-{event}.json"


def _entry(raw: bytes) -> dict[str, str | int]:
    return {"sha256": _checksum(raw), "size_bytes": len(raw)}


def _artifact_names(fd: int) -> set[str]:
    names: set[str] = set()
    with os.scandir(fd) as entries:
        for item in entries:
            names.add(item.name)
            if len(names) > _SESSION_COUNT * 2 + 3:
                raise JournalError("artifact_file_count_limit")
    return names


def _scan(
    fd: int,
    expected: RunDescriptor,
    *,
    expected_manifest_sha256: str | None = None,
    capture: _RunCapture | None = None,
) -> tuple[RunVerification, dict[str, dict[str, str | int]]]:
    def read(name: str, limit: int) -> bytes:
        if capture is None:
            return _read(fd, name, limit)
        return _read(fd, name, limit, observed=capture.observed)

    names = _artifact_names(fd)
    if _DESCRIPTOR not in names:
        raise JournalError("missing_descriptor")
    names.remove(_DESCRIPTOR)
    raw = read(_DESCRIPTOR, _METADATA_BYTES)
    if raw != _record(expected.model_dump(mode="json")):
        raise JournalError("descriptor_mismatch")
    files = {_DESCRIPTOR: _entry(raw)}
    previous = _checksum(raw)
    completed: list[SessionKey] = []
    pending = None
    for index, session in enumerate(expected.sessions):
        start = _name(index, "start")
        if start not in names:
            break
        names.remove(start)
        raw = read(start, _METADATA_BYTES)
        if raw != _record(_start_body(session, previous)):
            raise JournalError("start_identity_or_checksum")
        files[start] = _entry(raw)
        pending = session
        result = _name(index, "result")
        if result not in names:
            break
        names.remove(result)
        result_raw = read(result, _RESULT_BYTES)
        body = _decode_record(result_raw)
        try:
            outcome = _Result.model_validate_json(_encode(body))
        except ValidationError:
            raise JournalError("invalid_result_record") from None
        if outcome.projection is not None:
            _check_projection(outcome.projection)
        if outcome.session != session or outcome.start_sha256 != _checksum(raw):
            raise JournalError("result_identity_or_checksum")
        if capture is not None:
            capture.results.append(
                VerifiedRunResult(
                    session=outcome.session,
                    start_sha256=outcome.start_sha256,
                    status=outcome.status,
                    technical_code=outcome.technical_code,
                    timing=outcome.timing,
                    projection=None
                    if outcome.projection is None
                    else _freeze_object(outcome.projection),
                )
            )
        files[result] = _entry(result_raw)
        previous = _checksum(result_raw)
        completed.append(session)
        pending = None
    if names - {_MANIFEST, _PENDING}:
        raise JournalError("unexpected_or_out_of_order_artifact")
    published = _MANIFEST in names
    if names and len(completed) != _SESSION_COUNT:
        raise JournalError("premature_manifest")
    if names:
        manifest = _manifest(files)
        if published and read(_MANIFEST, _METADATA_BYTES) != manifest:
            raise JournalError("manifest_mismatch")
        if _PENDING in names and read(_PENDING, _METADATA_BYTES) != manifest:
            raise JournalError("pending_manifest_mismatch")
        if (
            published
            and expected_manifest_sha256 is not None
            and _checksum(manifest) != expected_manifest_sha256
        ):
            raise JournalError("expected_manifest_sha256_mismatch")
    if expected_manifest_sha256 is not None and not published:
        raise JournalError("missing_published_manifest")
    return RunVerification(tuple(completed), pending, published), files


def _start_body(session: SessionKey, previous: str) -> dict[str, object]:
    return {"session": session.model_dump(mode="json"), "previous_sha256": previous}


def _manifest(files: dict[str, dict[str, str | int]]) -> bytes:
    return _encode({"schema_version": 1, "files": files})


def _validate[T: BaseSchema](model: type[T], value: object, code: str) -> T:
    try:
        return model.model_validate(value)
    except ValidationError:
        raise JournalError(code) from None


def verify_run(
    directory: Path, *, expected: RunDescriptor, expected_manifest_sha256: str | None = None
) -> RunVerification:
    """Verify an intact prefix or the terminal manifest without acquiring write access."""
    with _verified_run(directory, expected, expected_manifest_sha256) as (state, _):
        return state


@contextmanager
def capture_verified_results(
    directory: Path, *, expected: RunDescriptor, expected_manifest_sha256: str
) -> Iterator[tuple[VerifiedRunResult, ...]]:
    """Yield pinned results for preflight checks and recheck publication on normal exit."""
    if expected_manifest_sha256 is None:
        raise JournalError("invalid_expected_manifest_sha256")
    with _verified_run(directory, expected, expected_manifest_sha256, capture_results=True) as (
        _,
        results,
    ):
        yield results


@contextmanager
def _verified_run(
    directory: Path,
    expected: RunDescriptor,
    expected_manifest_sha256: str | None,
    *,
    capture_results: bool = False,
) -> Iterator[tuple[RunVerification, tuple[VerifiedRunResult, ...]]]:
    expected = _validate(RunDescriptor, expected, "invalid_expected_descriptor")
    if expected_manifest_sha256 is not None and (
        not isinstance(expected_manifest_sha256, str)
        or not re.fullmatch(_SHA256, expected_manifest_sha256)
    ):
        raise JournalError("invalid_expected_manifest_sha256")
    directory = Path(directory).absolute()
    with _directory(directory) as fd:
        capture = _RunCapture(os.fstat(fd)) if capture_results else None
        state, _ = _scan(
            fd, expected, expected_manifest_sha256=expected_manifest_sha256, capture=capture
        )
        yield state, () if capture is None else tuple(capture.results)
        if capture is not None:
            capture.check_current(directory, fd)


class RunJournal:
    """Create a fresh journal. One instance authorizes each start in registration order."""

    def __init__(self, directory: Path, *, expected: RunDescriptor, actual: RunDescriptor):
        self._expected = _validate(RunDescriptor, expected, "invalid_expected_descriptor")
        actual = _validate(RunDescriptor, actual, "invalid_actual_descriptor")
        if self._expected != actual:
            raise JournalError("descriptor_mismatch")
        self._directory = Path(directory).absolute()
        self._lock = Lock()
        self._index = 0
        self._active: tuple[SessionKey, str] | None = None
        self._sealed = False
        descriptor = _record(actual.model_dump(mode="json"))
        with _directory(self._directory.parent) as parent_fd:
            try:
                os.mkdir(self._directory.name, mode=0o700, dir_fd=parent_fd)
            except FileExistsError:
                raise JournalError("run_directory_exists") from None
            with _directory(Path(self._directory.name), parent_fd=parent_fd) as fd:
                os.fsync(parent_fd)
                _write(fd, _DESCRIPTOR, descriptor)
                self._identity = os.fstat(fd)
                # Keep the original inode alive so it cannot be reused while this writer is open.
                self._release_directory = finalize(self, os.close, os.dup(fd))
        self._previous = _checksum(descriptor)

    def start(self, session: SessionKey) -> None:
        """Persist a start marker before the caller enters the corresponding session."""
        with self._lock:
            session = _validate(SessionKey, session, "invalid_session_identity")
            if self._sealed or self._index == _SESSION_COUNT:
                raise JournalError("journal_closed")
            if self._active is not None:
                raise JournalError("started_session_unrecorded")
            if session != self._expected.sessions[self._index]:
                raise JournalError("out_of_order_start")
            raw = _record(_start_body(session, self._previous))
            previous_name = _DESCRIPTOR if self._index == 0 else _name(self._index - 1, "result")
            with self._mutation() as fd:
                state, files = _scan(fd, self._expected)
                if (
                    state.published
                    or state.unrecorded_session is not None
                    or len(state.completed) != self._index
                    or files[previous_name]["sha256"] != self._previous
                ):
                    raise JournalError("journal_changed_before_start")
                _write(fd, _name(self._index, "start"), raw)
            self._active = session, _checksum(raw)
            self._sealed = False

    def finish(
        self,
        session: SessionKey,
        *,
        projection: dict[str, object] | None = None,
        timing: ModelTiming | None = None,
        technical_code: FailureCode | None = None,
    ) -> None:
        """Persist a result after the caller has finished or observed a technical failure."""
        with self._lock:
            session = _validate(SessionKey, session, "invalid_session_identity")
            if self._sealed:
                raise JournalError("journal_closed")
            if self._active is None or session != self._active[0]:
                raise JournalError("no_matching_start")
            if projection is not None:
                if technical_code is not None:
                    raise JournalError("invalid_session_result")
                _check_projection(projection)
            outcome = _validate(
                _Result,
                {
                    "session": session,
                    "start_sha256": self._active[1],
                    "status": "finished" if technical_code is None else "technical_failure",
                    "technical_code": technical_code,
                    "projection": projection,
                    "timing": timing,
                },
                "invalid_session_result",
            )
            raw = _record(outcome.model_dump())
            if len(raw) > _RESULT_BYTES:
                raise JournalError("result_size_limit")
            with self._mutation() as fd:
                try:
                    start = _read(fd, _name(self._index, "start"), _METADATA_BYTES)
                except FileNotFoundError:
                    raise JournalError("active_start_mismatch") from None
                if _checksum(start) != self._active[1]:
                    raise JournalError("active_start_mismatch")
                _write(fd, _name(self._index, "result"), raw)
            self._previous = _checksum(raw)
            self._active = None
            self._index += 1
            self._sealed = False

    def publish(self) -> None:
        """Verify all 16 pairs on disk and exclusively publish the terminal manifest."""
        with self._lock:
            if self._sealed or self._index != _SESSION_COUNT:
                raise JournalError("journal_not_ready_to_publish")
            with self._mutation() as fd:
                state, files = _scan(fd, self._expected)
                if (
                    state.published
                    or len(state.completed) != _SESSION_COUNT
                    or files[_name(_SESSION_COUNT - 1, "result")]["sha256"] != self._previous
                ):
                    raise JournalError("journal_changed_before_publication")
                _write(fd, _PENDING, _manifest(files))
                os.link(_PENDING, _MANIFEST, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                os.unlink(_PENDING, dir_fd=fd)
                os.fsync(fd)
            self._release_directory()

    @contextmanager
    def _mutation(self) -> Iterator[int]:
        self._sealed = True
        try:
            with _directory(self._directory) as fd:
                self._require_directory_identity(fd)
                yield fd
            with _directory(self._directory) as fd:
                self._require_directory_identity(fd)
        except BaseException:
            self._release_directory()
            raise

    def _require_directory_identity(self, fd: int) -> None:
        if not os.path.samestat(self._identity, os.fstat(fd)):
            raise JournalError("run_directory_identity_mismatch")
