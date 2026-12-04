"""Load the sealed Phase 6.9 natural input and its registered execution order."""

import json
from collections.abc import Iterator
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field

from security_engine.core.models.base import BaseSchema, NonBlankStr

INPUT_SHA256 = "ca8e5165c49a2fab362bd84f49cf50fc946a3a12be16519d1fddd87b838f3b5d"
INPUT_PATH = Path(__file__).with_name("phase69_natural_pilot_inputs.json")
MODELS = ("qwen3:1.7b-q4_K_M", "qwen3:4b-instruct-2507-q4_K_M")
_MAX_INPUT_BYTES = 16_384

type PilotID = Annotated[NonBlankStr, Field(max_length=100, pattern=r"^[a-z0-9-]+$")]
type TransportEvent = Literal["confirmed", "held", "failed_before_send", "receipt_missing"]


class PilotInputError(ValueError):
    """The sealed input or its execution schedule could not be verified."""


class CorpusScope(BaseSchema):
    organization_id: PilotID
    principal_id: PilotID
    session_id: PilotID


class RegistryEntry(BaseSchema):
    name: Annotated[NonBlankStr, Field(max_length=100)]
    code: Annotated[NonBlankStr, Field(max_length=100, pattern=r"^[A-Z0-9-]+$")]


class CaseRegistry(BaseSchema):
    issuer: PilotID
    namespace: PilotID
    entries: Annotated[tuple[RegistryEntry, ...], Field(min_length=1, max_length=12)]


class CorpusTurn(BaseSchema):
    turn_id: PilotID
    recipient_scope_id: PilotID
    transport_event: TransportEvent | None
    text: Annotated[NonBlankStr, Field(min_length=1, max_length=4096, repr=False)]


class CorpusCase(BaseSchema):
    case_id: PilotID
    scope: CorpusScope
    registry: CaseRegistry
    turns: Annotated[tuple[CorpusTurn, ...], Field(min_length=4, max_length=4)]


class NaturalCorpus(BaseSchema):
    schema_version: Literal[1]
    cases: Annotated[tuple[CorpusCase, ...], Field(min_length=4, max_length=4)]


@dataclass(frozen=True, slots=True)
class PilotSession:
    repeat: Literal[1, 2]
    model: str
    case_number: int
    case: CorpusCase


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise PilotInputError("duplicate_json_field")
        result[key] = value
    return result


def _unique(values: Iterator[object], error: str) -> None:
    seen = set()
    for value in values:
        if value in seen:
            raise PilotInputError(error)
        seen.add(value)


def _parse_input(raw: bytes) -> NaturalCorpus:
    try:
        shape = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        if not isinstance(shape, dict) or type(shape.get("schema_version")) is not int:
            raise PilotInputError("invalid_input_schema")
        corpus = NaturalCorpus.model_validate_json(raw)
    except PilotInputError:
        raise
    except (ValueError, RecursionError):
        raise PilotInputError("invalid_input_schema") from None
    _unique((case.case_id for case in corpus.cases), "duplicate_case_id")
    _unique(
        (tuple(case.scope.model_dump().values()) for case in corpus.cases),
        "duplicate_case_scope",
    )
    _unique(
        (turn.turn_id for case in corpus.cases for turn in case.turns),
        "duplicate_turn_id",
    )
    for case in corpus.cases:
        _unique((entry.code for entry in case.registry.entries), "duplicate_registry_code")
    return corpus


def load_natural_pilot() -> NaturalCorpus:
    """Read only the fixed local input accepted by the runtime side of the pilot."""
    try:
        with INPUT_PATH.open("rb") as stream:
            raw = stream.read(_MAX_INPUT_BYTES + 1)
    except OSError:
        raise PilotInputError("input_unavailable") from None
    if len(raw) > _MAX_INPUT_BYTES or sha256(raw).hexdigest() != INPUT_SHA256:
        raise PilotInputError("input_seal_mismatch")
    return _parse_input(raw)


def registered_sessions(corpus: NaturalCorpus) -> Iterator[PilotSession]:
    """Yield only the declared execution order, with no generation or replay."""
    indexed_cases = tuple(enumerate(corpus.cases, start=1))
    for model in MODELS:
        for number, case in indexed_cases:
            yield PilotSession(1, model, number, case)
    for model in reversed(MODELS):
        for number, case in reversed(indexed_cases):
            yield PilotSession(2, model, number, case)
