"""Verify a sealed Phase 6.9 journal before opening its scorer-only oracle."""

import json
from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from re import fullmatch
from typing import Literal

from pydantic import ValidationError

from security_engine.core.extraction import EntityType, Predicate
from security_engine.core.models.enums import AnalysisIssueCode

from .phase69_natural_authority import AUTHORITY_SHA256
from .phase69_natural_corpus import (
    _MAX_INPUT_BYTES,
    INPUT_SHA256,
    MODELS,
    NaturalCorpus,
    PilotInputError,
    _parse_input,
    _unique_object,
    registered_sessions,
)
from .phase69_run_artifacts import (
    JournalError,
    RunDescriptor,
    SessionKey,
    _directory,
    _read,
    capture_verified_results,
)
from .phase69_score_extraction import (
    ExtractionScoreError,
    Record,
    _array,
    _claims,
    _entities,
    _index,
    _mentions,
    _record,
    _span,
    _technical,
    _turns,
    score_extraction,
)

type ScoringPurpose = Literal["synthetic_test", "registered_evaluation"]

_MAX_ORACLE_BYTES = 512 * 1024
_ENTITY_TYPES = frozenset(EntityType)
_PREDICATES = frozenset(Predicate)
_ISSUES = frozenset(AnalysisIssueCode)
_CHUNK_ERRORS = (
    "llm_timeout",
    "llm_generation_incomplete",
    "llm_invalid_envelope",
    "llm_invalid_json",
    "llm_invalid_schema",
    "llm_processing_error",
)
_REJECTION_REASONS = (
    *_CHUNK_ERRORS,
    "wrong_offset",
    "missing_text",
    "ambiguous_text",
    "cross_context_quote",
    "quote_missing_component",
    "unsupported_mention_boundary",
    "missing_reference",
    "reference_at_wrong_position",
    "unresolved_reference",
    "unresolved_coreference",
    "hard_boundary",
    "call_limit",
    "observed_input_budget_overrun",
    "unsupported_entity_type_or_value",
    "claim_not_verified",
    "unsupported_predicate",
    "unsupported_semantics",
    "unsupported_value",
    "suspected_instruction",
    "type_conflict",
    "unresolved_alias",
)
_REJECTION_CATEGORIES = (
    None,
    "evidence_mismatch",
    "argument_mismatch",
    "processing_limit",
    "timeout",
    "analysis_failure",
    "unsupported_relation",
    "unsupported_attribute",
    "direction_mismatch",
)


class RegisteredScoreError(ValueError):
    """Scoring was refused. Messages are fixed codes without source or oracle contents."""


@dataclass(frozen=True, slots=True)
class RegisteredEvaluationAuthorization:
    """The caller's external approval to use these pins for genuine evaluation."""

    manifest_sha256: str
    oracle_sha256: str


@dataclass(frozen=True, slots=True)
class _SourceTurn:
    occurrence: Record
    text_sha256: str
    length: int


@dataclass(frozen=True, slots=True)
class _VerifiedSession:
    key: SessionKey
    technical_code: str | None
    prediction: Record | None


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise RegisteredScoreError(code)


def _digest(value: object) -> bool:
    return type(value) is str and fullmatch(r"[0-9a-f]{64}", value) is not None


def _reject_constant(_: str) -> None:
    raise ValueError("invalid_json_constant")


def _oracle_document(raw: bytes) -> Record:
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant
        )
        return _record(value, "schema_version input_fixture turns")
    except (ValueError, RecursionError):
        raise RegisteredScoreError("invalid_oracle_json") from None


def _source_plan(
    expected: RunDescriptor, corpus_bytes: bytes
) -> dict[str, tuple[_SourceTurn, ...]]:
    _require(
        type(corpus_bytes) is bytes
        and len(corpus_bytes) <= _MAX_INPUT_BYTES
        and sha256(corpus_bytes).hexdigest() == expected.corpus_sha256,
        "corpus_digest_mismatch",
    )
    try:
        corpus: NaturalCorpus = _parse_input(corpus_bytes)
    except (PilotInputError, UnicodeError):
        raise RegisteredScoreError("invalid_corpus") from None

    sources = {
        case.case_id: tuple(
            _SourceTurn(
                occurrence={
                    "case_id": case.case_id,
                    "turn_id": turn.turn_id,
                    "case_index": case_index,
                    "turn_index": turn_index,
                    "scope": case.scope.model_dump()
                    | {"recipient_scope_id": turn.recipient_scope_id},
                },
                text_sha256=sha256(turn.text.encode("utf-8")).hexdigest(),
                length=len(turn.text),
            )
            for turn_index, turn in enumerate(case.turns)
        )
        for case_index, case in enumerate(corpus.cases)
    }
    _require(
        all(
            key.case_id in sources
            and key.case_ref == sources[key.case_id][0].occurrence["case_index"] + 1
            for key in expected.sessions
        ),
        "descriptor_case_mismatch",
    )
    if expected.corpus_sha256 == INPUT_SHA256:
        _require(
            tuple((key.model, key.repeat, key.case_id, key.case_ref) for key in expected.sessions)
            == tuple(
                (session.model, session.repeat, session.case.case_id, session.case_number)
                for session in registered_sessions(corpus)
            ),
            "registered_session_order_mismatch",
        )
    return sources


def _check_turn_identity(turn: Record, source: _SourceTurn) -> None:
    _require(turn["occurrence"] == source.occurrence, "occurrence_mismatch")
    _require(turn["text_sha256"] == source.text_sha256, "source_mismatch")


def _bounded_span(value: object, length: int) -> None:
    _, end = _span(value, oracle=False)
    _require(end <= length, "projection_span_out_of_bounds")


def _check_diagnostics(turn: Record, length: int) -> None:
    if turn["diagnostics"] is None:
        return
    diagnostics = _record(turn["diagnostics"], "rejections findings chunk_issues")
    mismatch = False
    for row in _array(diagnostics["rejections"]):
        item = _record(row, "stage reason category chunk_start source_span")
        _require(
            item["stage"] in ("chunking", "llm", "evidence", "semantics", "entities", "resolution")
            and item["reason"] in _REJECTION_REASONS
            and item["category"] in _REJECTION_CATEGORIES,
            "invalid_diagnostic_code",
        )
        mismatch |= item["category"] == "evidence_mismatch"
        if item["chunk_start"] is not None:
            _require(_index(item["chunk_start"]) < length, "projection_span_out_of_bounds")
        if item["source_span"] is not None:
            _bounded_span(item["source_span"], length)
    _require(mismatch is turn["evidence_mismatch"], "invalid_evidence_mismatch")
    for row in _array(diagnostics["findings"]):
        item = _record(row, "reason source_span disposition kind")
        _require(
            item["reason"]
            in ("claim_state_mismatch", "rule_candidate_recovered", "llm_candidate_missing")
            and item["disposition"] == "recovered"
            and item["kind"] in ("relation", "attribute"),
            "invalid_diagnostic_code",
        )
        _bounded_span(item["source_span"], length)
    for row in _array(diagnostics["chunk_issues"]):
        item = _record(row, "start end error invalid_candidates")
        _bounded_span({"start": item["start"], "end": item["end"]}, length)
        _require(item["error"] in (None, "unprocessed", *_CHUNK_ERRORS), "invalid_diagnostic_code")
        for candidate in _array(item["invalid_candidates"]):
            entry = _record(candidate, "collection index")
            _require(
                entry["collection"] in ("entities", "attributes", "relations"),
                "invalid_diagnostic_code",
            )
            _index(entry["index"])


def _check_label(value: str, vocabulary: frozenset) -> None:
    _require(
        value in vocabulary or (value.startswith("sha256:") and _digest(value[7:])),
        "invalid_projection_label",
    )


def _check_prediction(value: object, key: SessionKey, sources: tuple[_SourceTurn, ...]) -> Record:
    prediction = _record(value, "schema_version model repeat turns")
    _require(
        _index(prediction["schema_version"]) == 1
        and prediction["model"] == key.model
        and _index(prediction["repeat"]) == key.repeat,
        "projection_session_mismatch",
    )
    turns = _turns(prediction["turns"], "entities technical evidence_mismatch diagnostics")
    _require(len(turns) == len(sources), "projection_coverage_mismatch")
    for turn, source in zip(turns.values(), sources, strict=True):
        _check_turn_identity(turn, source)
        _technical(turn)
        issues = turn["technical"]["issues"]
        _require(
            set(issues) <= _ISSUES and len(issues) == len(set(issues)), "invalid_projection_issue"
        )
        _require(turn["unresolved"] is None, "unsupported_unresolved")
        _check_diagnostics(turn, source.length)
        mentions = _mentions(turn, oracle=False)
        entities = _entities(turn, mentions)
        claims = _claims(turn, entities, oracle=False)
        for index, (label, (_, end)) in enumerate(mentions.values()):
            _require(turn["mentions"][index]["index"] == index, "invalid_projection_index")
            _check_label(label, _ENTITY_TYPES)
            _require(end <= source.length, "projection_span_out_of_bounds")
        for index, (label, _) in enumerate(entities.values()):
            _require(turn["entities"][index]["index"] == index, "invalid_projection_index")
            _check_label(label, _ENTITY_TYPES)
        for meaning, citations in claims:
            _check_label(meaning[1], _PREDICATES)
            _require(
                all(end <= source.length for _, end in citations), "projection_span_out_of_bounds"
            )
    return prediction


def _verified_sessions(
    directory: Path,
    expected: RunDescriptor,
    manifest_sha256: str,
    sources: dict[str, tuple[_SourceTurn, ...]],
) -> list[_VerifiedSession]:
    sessions = []
    with capture_verified_results(
        directory, expected=expected, expected_manifest_sha256=manifest_sha256
    ) as results:
        _require(
            all(
                result.timing is None or result.timing.measurement_source != "mock_rehearsal"
                for result in results
            ),
            "mock_rehearsal_not_scorable",
        )
        for result in results:
            key = result.session
            if result.status == "technical_failure":
                sessions.append(_VerifiedSession(key, result.technical_code, None))
                continue
            prediction = _check_prediction(result.copy_projection(), key, sources[key.case_id])
            sessions.append(_VerifiedSession(key, None, prediction))
    return sessions


def _case_oracles(
    oracle_path: Path,
    oracle_sha256: str,
    corpus_sha256: str,
    sources: dict[str, tuple[_SourceTurn, ...]],
) -> dict[str, Record]:
    try:
        with _directory(oracle_path.parent) as fd:
            raw = _read(fd, oracle_path.name, _MAX_ORACLE_BYTES)
    except JournalError:
        raise RegisteredScoreError("oracle_unavailable") from None
    _require(sha256(raw).hexdigest() == oracle_sha256, "oracle_digest_mismatch")
    oracle = _oracle_document(raw)
    fixture = _record(oracle["input_fixture"], "path sha256")
    _require(
        _index(oracle["schema_version"]) == 1
        and type(fixture["path"]) is str
        and bool(fixture["path"])
        and fixture["sha256"] == corpus_sha256,
        "oracle_fixture_mismatch",
    )
    turns = _turns(oracle["turns"], "")
    _require(len(turns) == sum(map(len, sources.values())), "oracle_coverage_mismatch")
    cases = {}
    for case_id, rows in sources.items():
        selected = []
        for source in rows:
            turn = turns.get((case_id, source.occurrence["turn_id"]))
            _require(turn is not None, "oracle_coverage_mismatch")
            _check_turn_identity(turn, source)
            selected.append(turn)
        cases[case_id] = oracle | {"turns": selected}
    return cases


def _score_session(session: _VerifiedSession, oracle: Record, registered_turns: int) -> Record:
    report = session.key.model_dump(mode="json") | {"registered_turns": registered_turns}
    if session.prediction is None:
        return report | {
            "status": "unscored_technical_failure",
            "technical_code": session.technical_code,
            "measured_turns": None,
            "score": None,
        }
    score = score_extraction(oracle, session.prediction)
    return report | {
        "status": "scored",
        "technical_code": None,
        "measured_turns": len(score["turns"]),
        "score": score,
    }


def _denominators(rows: Iterable[Record]) -> Record:
    totals = {
        "registered_sessions": 0,
        "scored_sessions": 0,
        "unscored_sessions": 0,
        "registered_turns": 0,
        "scored_turns": 0,
        "sessions_with_unknown_measured_turn_count": 0,
    }
    for row in rows:
        totals["registered_sessions"] += 1
        totals["registered_turns"] += row["registered_turns"]
        if row["measured_turns"] is None:
            totals["unscored_sessions"] += 1
            totals["sessions_with_unknown_measured_turn_count"] += 1
        else:
            totals["scored_sessions"] += 1
            totals["scored_turns"] += row["measured_turns"]
    return totals


def score_registered(
    directory: Path,
    *,
    expected: RunDescriptor,
    expected_manifest_sha256: str,
    corpus_bytes: bytes,
    oracle_path: Path,
    expected_oracle_sha256: str,
    purpose: ScoringPurpose,
    authorization: RegisteredEvaluationAuthorization | None = None,
) -> Record:
    """Score a verified local journal using caller-pinned inputs without running a model."""
    _require(isinstance(expected, RunDescriptor), "expected_descriptor_required")
    _require(_digest(expected_manifest_sha256), "invalid_expected_manifest_sha256")
    _require(_digest(expected_oracle_sha256), "invalid_expected_oracle_sha256")
    _require(
        type(purpose) is str and purpose in ("synthetic_test", "registered_evaluation"),
        "invalid_scoring_purpose",
    )
    try:
        expected = RunDescriptor.model_validate(expected)
    except ValidationError:
        raise RegisteredScoreError("invalid_expected_descriptor") from None
    if purpose == "registered_evaluation":
        _require(
            type(authorization) is RegisteredEvaluationAuthorization
            and authorization.manifest_sha256 == expected_manifest_sha256
            and authorization.oracle_sha256 == expected_oracle_sha256,
            "registered_evaluation_authorization_required",
        )
        _require(
            (expected.corpus_sha256, expected.authority_sha256, expected.models)
            == (INPUT_SHA256, AUTHORITY_SHA256, MODELS),
            "registered_descriptor_mismatch",
        )
    else:
        _require(authorization is None, "unexpected_registered_evaluation_authorization")

    try:
        sources = _source_plan(expected, corpus_bytes)
        sessions = _verified_sessions(directory, expected, expected_manifest_sha256, sources)
        oracles = _case_oracles(
            oracle_path, expected_oracle_sha256, expected.corpus_sha256, sources
        )
        reports = [
            _score_session(session, oracles[session.key.case_id], len(sources[session.key.case_id]))
            for session in sessions
        ]
    except (JournalError, ExtractionScoreError) as exc:
        raise RegisteredScoreError(str(exc)) from None
    except UnicodeError:
        raise RegisteredScoreError("invalid_scoring_unicode") from None

    return {
        "schema_version": 1,
        "purpose": purpose,
        "manifest_sha256": expected_manifest_sha256,
        "oracle_sha256": expected_oracle_sha256,
        "sessions": reports,
        "denominators": _denominators(reports),
        "by_model_repeat": [
            {"model": model, "repeat": repeat}
            | _denominators(
                row for row in reports if row["model"] == model and row["repeat"] == repeat
            )
            for model in expected.models
            for repeat in (1, 2)
        ],
        "by_case": [
            {"case_id": case_id}
            | _denominators(row for row in reports if row["case_id"] == case_id)
            for case_id in sources
        ],
    }
