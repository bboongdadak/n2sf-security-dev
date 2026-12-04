"""Score one verified Phase 6.9 extraction projection against its registered oracle scope."""

from collections import Counter
from hashlib import sha256
from math import isfinite
from re import fullmatch
from typing import Any

type Record = dict[str, Any]
type Span = tuple[int, int]
type Mention = tuple[str, Span]
type Entity = tuple[str, list[Mention]]
type Argument = tuple[str, Mention]
type Claim = tuple[Argument, str, tuple, str, str, bool]
type CitedClaim = tuple[Claim, tuple[Span, ...]]

_STATUSES = ("success", "partial", "failed")
_SCORED_AXES = ("mentions", "claims", "citations")
_SCOPE = "organization_id principal_id session_id recipient_scope_id"
_LITERAL_TYPES = {"integer": int, "float": float, "boolean": bool}


class ExtractionScoreError(ValueError):
    """The inputs cannot be scored. Messages are fixed codes without input contents."""


def _require(condition: bool, code: str = "invalid_structure") -> None:
    if not condition:
        raise ExtractionScoreError(code)


def _record(value: Any, fields: str) -> Record:
    _require(type(value) is dict and value.keys() == set(fields.split()))
    return value


def _array(value: Any) -> list:
    _require(type(value) is list)
    return value


def _string(value: Any) -> str:
    _require(type(value) is str and bool(value))
    return value


def _index(value: Any) -> int:
    _require(type(value) is int and value >= 0)
    return value


def _digest(value: Any) -> str:
    _require(type(value) is str and fullmatch(r"[0-9a-f]{64}", value) is not None)
    return value


def _unique(values: list, code: str) -> set:
    unique = set(values)
    _require(len(unique) == len(values), code)
    return unique


def _turns(rows: Any, fields: str) -> dict[tuple[str, str], Record]:
    turns = {}
    positions = set()
    for row in _array(rows):
        turn = _record(row, f"occurrence text_sha256 mentions claims unresolved {fields}")
        ref = _record(turn["occurrence"], "case_id turn_id case_index turn_index scope")
        key = (_string(ref["case_id"]), _string(ref["turn_id"]))
        position = (_index(ref["case_index"]), _index(ref["turn_index"]))
        _require(key not in turns and position not in positions, "duplicate_occurrence")
        for component in _record(ref["scope"], _SCOPE).values():
            _string(component)
        _digest(turn["text_sha256"])
        turns[key] = turn
        positions.add(position)
    return turns


def _span(value: Any, *, oracle: bool) -> Span:
    span = _record(value, "start end text" if oracle else "start end")
    start, end = _index(span["start"]), _index(span["end"])
    _require(start < end)
    if oracle:
        _require(len(_string(span["text"])) == end - start)
    return start, end


def _mentions(turn: Record, *, oracle: bool) -> dict[str | int, Mention]:
    id_field = "id" if oracle else "index"
    mentions = {}
    for row in _array(turn["mentions"]):
        mention = _record(row, f"{id_field} entity_type span")
        key = _string(mention[id_field]) if oracle else _index(mention[id_field])
        _require(key not in mentions, "duplicate_mention")
        mentions[key] = (_string(mention["entity_type"]), _span(mention["span"], oracle=oracle))
    _unique(list(mentions.values()), "duplicate_mention")
    return mentions


def _entities(turn: Record, mentions: dict[str | int, Mention]) -> dict[int, Entity]:
    entities = {}
    attached = set()
    for row in _array(turn["entities"]):
        entity = _record(row, "index entity_type mention_indices")
        key = _index(entity["index"])
        _require(key not in entities, "duplicate_entity")
        entity_type = _string(entity["entity_type"])
        linked = []
        for index in _array(entity["mention_indices"]):
            _index(index)
            _require(index in mentions, "missing_argument_reference")
            _require(index not in attached, "duplicate_mention_link")
            attached.add(index)
            linked.append(mentions[index])
        entities[key] = (entity_type, linked)
    return entities


def _argument(links: list[Mention], spans: tuple[Span, ...]) -> Mention:
    if len(links) == 1:
        return links[0]
    cited = [
        (entity_type, (left, right))
        for entity_type, (left, right) in links
        if any(start <= left and right <= end for start, end in spans)
    ]
    _require(len(cited) == 1, "ambiguous_argument")
    return cited[0]


def _literal(obj: Record, *, oracle: bool) -> tuple:
    datatype = _string(obj.get("datatype"))
    value_field = "value_sha256" if datatype == "string" and not oracle else "value"
    _record(obj, f"kind datatype {value_field} value_span")
    value = obj[value_field]
    if oracle:
        _require(datatype in ("string", "integer"))
        _span(obj["value_span"], oracle=True)
    else:
        _require(obj["value_span"] is None, "unsupported_literal_anchor")
    if datatype == "string":
        exact_value = (
            sha256(_string(value).encode("utf-8")).hexdigest() if oracle else _digest(value)
        )
    else:
        _require(type(value) is _LITERAL_TYPES.get(datatype))
        _require(datatype != "float" or isfinite(value))
        exact_value = value
    return ("literal", datatype, exact_value)


def _resolve(ref: Any, arguments: dict, citations: tuple[Span, ...], *, oracle: bool) -> Argument:
    key = _string(ref) if oracle else _index(ref)
    _require(key in arguments, "missing_argument_reference")
    if oracle:
        mention = arguments[key]
        return mention[0], mention
    entity_type, links = arguments[key]
    return entity_type, _argument(links, citations)


def _claims(turn: Record, arguments: dict, *, oracle: bool) -> set[CitedClaim]:
    claims = []
    ids = set()
    ref_field = "mention_id" if oracle else "entity_index"
    fields = "subject predicate object polarity certainty is_hypothetical source_spans"
    for row in _array(turn["claims"]):
        claim = _record(row, f"id {fields}" if oracle else fields)
        if oracle:
            claim_id = _string(claim["id"])
            _require(claim_id not in ids, "duplicate_claim")
            ids.add(claim_id)
        coords = [_span(span, oracle=oracle) for span in _array(claim["source_spans"])]
        citations = tuple(sorted(_unique(coords, "duplicate_citation")))
        _require(bool(citations))

        subject = claim["subject"]
        if not oracle:
            subject = _record(subject, "entity_index")["entity_index"]
        subject = _resolve(subject, arguments, citations, oracle=oracle)
        obj = claim["object"]
        _require(type(obj) is dict)
        kind = obj.get("kind")
        if kind == "entity":
            ref = _record(obj, f"kind {ref_field}")[ref_field]
            target = ("entity", _resolve(ref, arguments, citations, oracle=oracle))
        else:
            _require(kind == "literal")
            target = _literal(obj, oracle=oracle)
        predicate = _string(claim["predicate"])
        polarity, certainty = claim["polarity"], claim["certainty"]
        hypothetical = claim["is_hypothetical"]
        _require(
            polarity in ("positive", "negative")
            and certainty in ("certain", "uncertain", "unknown")
        )
        _require(type(hypothetical) is bool)
        meaning = (subject, predicate, target, polarity, certainty, hypothetical)
        claims.append((meaning, citations))
    return _unique(claims, "duplicate_claim")


def _technical(turn: Record) -> Record:
    state = _record(turn["technical"], "status issues complete")
    status, complete = state["status"], state["complete"]
    issues = [_string(issue) for issue in _array(state["issues"])]
    mismatch = turn["evidence_mismatch"]
    _require(status in _STATUSES and complete is (status == "success"))
    _require(bool(issues) == (status != "success"))
    _require(mismatch is None or type(mismatch) is bool)
    _require(mismatch is not True or not complete)
    _require((mismatch is None) == (turn["diagnostics"] is None))
    has_output = any(_array(turn[field]) for field in ("mentions", "entities", "claims"))
    _require(status != "failed" or not has_output)
    _require(status != "partial" or has_output)
    return {"status": status, "complete": complete, "evidence_mismatch": mismatch}


def _metric(expected: int, predicted: int, matched: int) -> Record:
    return {
        "expected": expected,
        "predicted": predicted,
        "matched": matched,
        "precision": matched / predicted if predicted else None,
        "recall": matched / expected if expected else None,
        "f1": 2 * matched / (expected + predicted) if (expected + predicted) else None,
    }


def _score_turn(gold: Record, prediction: Record) -> Record:
    _array(gold["unresolved"])
    _require(prediction["unresolved"] is None, "unsupported_unresolved")
    technical = _technical(prediction)
    gold_mentions = _mentions(gold, oracle=True)
    predicted_mentions = _mentions(prediction, oracle=False)
    gold_claims = _claims(gold, gold_mentions, oracle=True)
    predicted_claims = _claims(prediction, _entities(prediction, predicted_mentions), oracle=False)
    gold_meanings = Counter(meaning for meaning, _ in gold_claims)
    predicted_meanings = Counter(meaning for meaning, _ in predicted_claims)
    return {
        "occurrence": gold["occurrence"] | {"scope": gold["occurrence"]["scope"].copy()},
        "technical": technical,
        "mentions": _metric(
            len(gold_mentions),
            len(predicted_mentions),
            len(set(gold_mentions.values()) & set(predicted_mentions.values())),
        ),
        "claims": _metric(
            len(gold_claims), len(predicted_claims), (gold_meanings & predicted_meanings).total()
        ),
        "citations": _metric(
            len(gold_claims), len(predicted_claims), len(gold_claims & predicted_claims)
        ),
        "literal_anchors": None,
        "unresolved": None,
    }


def score_extraction(oracle: Record, predictions: Record) -> Record:
    """Return per-turn and micro scores for one registered coverage and model/repeat."""
    _record(oracle, "schema_version input_fixture turns")
    fixture = _record(oracle["input_fixture"], "path sha256")
    _string(fixture["path"])
    _digest(fixture["sha256"])
    _record(predictions, "schema_version model repeat turns")
    for document in (oracle, predictions):
        _require(_index(document["schema_version"]) == 1, "unsupported_version")
    model, repeat = _string(predictions["model"]), _index(predictions["repeat"])
    expected = _turns(oracle["turns"], "")
    observed = _turns(predictions["turns"], "entities technical evidence_mismatch diagnostics")
    _require(bool(expected) and expected.keys() == observed.keys(), "coverage_mismatch")
    for key, gold in expected.items():
        prediction = observed[key]
        _require(gold["occurrence"] == prediction["occurrence"], "occurrence_mismatch")
        _require(gold["text_sha256"] == prediction["text_sha256"], "source_mismatch")

    turns = [_score_turn(gold, observed[key]) for key, gold in expected.items()]
    totals = {
        axis: _metric(
            sum(turn[axis]["expected"] for turn in turns),
            sum(turn[axis]["predicted"] for turn in turns),
            sum(turn[axis]["matched"] for turn in turns),
        )
        for axis in _SCORED_AXES
    }
    counts = Counter(turn["technical"]["status"] for turn in turns)
    return {
        "model": model,
        "repeat": repeat,
        "turns": turns,
        "technical": {status: counts[status] for status in _STATUSES},
        **totals,
        "literal_anchors": None,
        "unresolved": None,
    }
