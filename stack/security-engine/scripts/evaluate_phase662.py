"""Compare unverified semantic proposals, registered rules, and hybrid inference."""

import argparse
import asyncio
import json
import platform
import sys
from collections import Counter
from dataclasses import dataclass
from math import ceil
from pathlib import Path
from statistics import median
from time import perf_counter

from evaluate_phase661 import (
    SCOPE,
    Fixture,
    Key,
    Prediction,
    Witness,
    _metrics,
    _predictions,
    _prepare,
    _valid_claim,
    _validity,
)
from pydantic import BaseModel

from security_engine.core.llm import (
    LLMMetadata,
    LLMRequest,
    LLMResponse,
    OllamaClient,
    OllamaSettings,
)
from security_engine.core.models import EntityReference
from security_engine.engines.aggregation import (
    HybridInferenceEngine,
    HybridInferenceResult,
    InferenceArgument,
    InferenceResult,
    KnowledgeGraphRetriever,
    RuleInferenceEngine,
)

CASES = Path(__file__).with_name("phase662_evaluation_cases.json")
METHODS = ("llm", "rules", "hybrid")
NOVELTY = {"new_combination": "new", "undetermined": "unknown"}


class RecordedClient:
    """Capture the single real generation for the paired unverified baseline."""

    def __init__(self, client: OllamaClient) -> None:
        self.client = client
        self.requests: list[LLMRequest] = []
        self.response: LLMResponse | None = None
        self.seconds = 0.0

    async def generate[OutputT: BaseModel](
        self, request: LLMRequest, response_model: type[OutputT]
    ) -> LLMResponse[OutputT]:
        started = perf_counter()
        self.requests.append(request)
        try:
            response = await self.client.generate(request, response_model)
            self.response = response
            return response
        finally:
            self.seconds += perf_counter() - started

    async def aclose(self) -> None:
        await self.client.aclose()


@dataclass
class Output:
    predictions: list[Prediction]
    counterevidence: set[frozenset[str]]
    calls: int
    input_tokens: int | None
    output_tokens: int | None
    seconds: float
    gaps: tuple[str, ...] = ()


def _atom(ref: str, context: dict) -> str | tuple[str, str | int | float | bool]:
    row = context["atoms"].get(ref)
    if row is None:
        return f"<invalid atom {ref}>"
    if "value" in row:
        return row["type"], row["value"]
    return row["name"]


def _raw_claim(ref: str, context: dict, fixture: Fixture) -> tuple[str | None, str | None]:
    row = context["claims"].get(ref)
    if row is None:
        return None, None
    matches = set()
    for statement_id, statement in fixture.statements.items():
        source = statement.source_spans[0].input_id
        side = "C" if source == fixture.current.input.input_id else "H"
        subject = fixture.entity_names[statement.subject.entity_id]
        obj = statement.object
        obj_key = (
            fixture.entity_names[obj.entity_id]
            if isinstance(obj, EntityReference)
            else (obj.datatype.value, obj.value)
        )
        if (
            side == row["side"]
            and statement.predicate == row["predicate"]
            and subject == _atom(row["subject"], context)
            and obj_key == _atom(row["object"], context)
            and statement.polarity.value == row["polarity"]
            and statement.certainty.value == row["certainty"]
            and statement.is_hypothetical == row["hypothetical"]
            and [
                fixture.texts[span.input_id][span.start : span.end]
                for span in statement.source_spans
            ]
            == row["quotes"]
        ):
            matches.add(fixture.statement_names[statement_id])
    return (next(iter(matches)), row["side"]) if len(matches) == 1 else (None, row["side"])


def _unverified(
    recording: RecordedClient, fixture: Fixture
) -> tuple[list[Prediction], set[frozenset[str]], dict[str, int]]:
    if not recording.requests or recording.response is None:
        return [], set(), {}
    context = json.loads(recording.requests[0].messages[-1].content)
    predictions = []
    refutations = set()
    invalid = Counter()
    for proposal in recording.response.output.proposals:
        labels, sides = set(), set()
        candidate = context["candidates"].get(proposal.candidate)
        valid = candidate is not None
        if candidate is None:
            invalid["candidate"] += 1
        for ref in proposal.evidence:
            label, side = _raw_claim(ref, context, fixture)
            if label is None or candidate is None or ref not in candidate["claims"]:
                invalid["citation"] += 1
                valid = False
            if label is not None:
                labels.add(label)
            if side is not None:
                sides.add(side)
        for ref in proposal.arguments:
            if ref not in context["atoms"]:
                invalid["argument"] += 1
                valid = False
        if proposal.kind == "counterevidence":
            if valid:
                refutations.add(_opposing_labels(labels, fixture))
            else:
                refutations.add(frozenset({"<invalid refutation>"}))
            continue
        key = (proposal.predicate, *(_atom(ref, context) for ref in proposal.arguments))
        registered = proposal.predicate in context["rules"]
        # Registered heads are treated as asserted by this comparison baseline.
        # Possible heads express hypotheses by definition. Citing H and C alone
        # is the baseline novelty heuristic, with no view-closure comparison.
        novelty = (
            "new"
            if sides == {"H", "C"}
            else {"H": "history", "C": "current"}.get(next(iter(sides), ""), "unknown")
        )
        predictions.append(
            Prediction(
                key,
                "confirmed" if registered else "potential",
                novelty,
                (Witness(frozenset(labels), 0, False, valid),),
            )
        )
    return predictions, refutations, dict(invalid)


def _arguments(predicate: str, arguments: tuple[InferenceArgument, ...], fixture: Fixture) -> Key:
    parts = []
    for argument in arguments:
        if argument.entity is not None:
            parts.append(fixture.entity_names[argument.entity.entity_id])
        else:
            parts.append((argument.literal.datatype.value, argument.literal.value))
    return predicate, *parts


def _opposing_labels(labels: set[str], fixture: Fixture) -> frozenset[str]:
    negative = {
        fixture.statement_names[statement_id]
        for statement_id, statement in fixture.statements.items()
        if statement.polarity.value == "negative"
    }
    return frozenset(labels & negative or labels)


def _rule_refutations(rules: InferenceResult, fixture: Fixture) -> set[frozenset[str]]:
    return {
        frozenset({fixture.statement_names[claim.statement.statement_id]})
        for node in rules.proof.nodes
        if (claim := node.claim) is not None
        and claim.statement.polarity.value == "negative"
        and _valid_claim(claim, fixture)
    }


def _verified_hypotheses(hybrid: HybridInferenceResult, fixture: Fixture) -> list[Prediction]:
    return [
        Prediction(
            _arguments(finding.predicate, finding.arguments, fixture),
            finding.mode.value,
            NOVELTY.get(finding.novelty.value, finding.novelty.value),
            (
                Witness(
                    frozenset(
                        fixture.statement_names[item.claim.statement.statement_id]
                        for item in finding.evidence
                    ),
                    0,
                    False,
                    all(
                        _valid_claim(item.claim, fixture)
                        and item.citations == item.claim.statement.source_spans
                        for item in finding.evidence
                    ),
                ),
            ),
        )
        for finding in hybrid.hypotheses
    ]


async def _run_case(client: OllamaClient, case: dict) -> tuple[dict[str, Output], dict]:
    fixture = _prepare(case)
    retriever = KnowledgeGraphRetriever(fixture.store)
    inputs = {"authority": fixture.authority, "current": fixture.current}
    start = perf_counter()
    snapshot = retriever.build(SCOPE, **inputs)
    graph_seconds = perf_counter() - start
    validity = _validity(snapshot, case, fixture)

    rules_engine = RuleInferenceEngine(retriever)
    start = perf_counter()
    rules = rules_engine.infer(snapshot, **inputs, validity=validity)
    rules_seconds = perf_counter() - start

    recorded = RecordedClient(client)
    engine = HybridInferenceEngine(retriever, recorded)
    start = perf_counter()
    hybrid = await engine.infer(snapshot, **inputs, validity=validity)
    hybrid_seconds = perf_counter() - start
    assert hybrid.rules == rules and engine.is_current(hybrid, **inputs, validity=validity)

    rule_predictions = _predictions(rules, fixture)
    rule_refutations = _rule_refutations(rules, fixture)
    raw, raw_refutations, invalid = _unverified(recorded, fixture)
    semantic_refutations = {
        _opposing_labels(
            {
                fixture.statement_names[item.claim.statement.statement_id]
                for item in finding.evidence
            },
            fixture,
        )
        for finding in hybrid.counterevidence
    }
    metrics = hybrid.metrics
    gaps = tuple(issue.value for issue in hybrid.issues)
    result = {
        "llm": Output(
            raw,
            raw_refutations,
            len(recorded.requests),
            metrics.input_tokens,
            metrics.output_tokens,
            graph_seconds + metrics.selection_seconds + recorded.seconds,
            gaps if recorded.response is None else (),
        ),
        "rules": Output(
            rule_predictions,
            rule_refutations,
            0,
            0,
            0,
            graph_seconds + rules_seconds,
            tuple(issue.value for issue in rules.issues),
        ),
        "hybrid": Output(
            rule_predictions + _verified_hypotheses(hybrid, fixture),
            rule_refutations | semantic_refutations,
            metrics.calls,
            metrics.input_tokens,
            metrics.output_tokens,
            graph_seconds + hybrid_seconds,
            gaps,
        ),
    }
    return result, {
        "case": case["id"],
        "group": case["group"],
        "raw_proposals": len(recorded.response.output.proposals) if recorded.response else 0,
        "invalid_raw_references": invalid,
        "validated_rule_matches": len(hybrid.matches),
        "rejected": dict(Counter(str(item.reason) for item in hybrid.rejected)),
        "coverage": hybrid.coverage.value,
        "estimated_input_tokens": metrics.estimated_input_tokens,
        "gaps": gaps,
    }


class FabricatedReferenceClient:
    """Submit structurally valid but fabricated fields on a held-out snapshot."""

    fields = (
        ("claim", "evidence", ["s999"]),
        ("entity", "arguments", ["e999", "$target", "$value"]),
        ("value", "arguments", ["$actor", "$target", "v999"]),
        ("candidate", "candidate", "c999"),
        ("predicate", "predicate", "fabricated_association"),
    )

    async def generate[OutputT: BaseModel](
        self, request: LLMRequest, response_model: type[OutputT]
    ) -> LLMResponse[OutputT]:
        data = json.loads(request.messages[-1].content)
        candidate_id, candidate = next(iter(data["candidates"].items()))
        selected = {
            data["claims"][ref]["predicate"]: (ref, data["claims"][ref])
            for ref in candidate["support"]
        }
        operator, operation = selected["operates"]
        window, schedule = selected["scheduled_for"]
        terms = {
            "$actor": operation["subject"],
            "$target": operation["object"],
            "$value": schedule["object"],
        }
        genuine = {
            "candidate": candidate_id,
            "kind": "conclusion",
            "predicate": "operating_schedule",
            "arguments": list(terms.values()),
            "evidence": [operator, window],
        }
        proposals = [genuine]
        for _, field, value in self.fields:
            if isinstance(value, list):
                value = [terms.get(item, item) for item in value]
            proposals.append({**genuine, field: value})
        output = response_model.model_validate_json(json.dumps({"proposals": proposals}))
        return LLMResponse(
            output=output,
            metadata=LLMMetadata(
                model="independent-fixture",
                elapsed_seconds=0.0,
                input_tokens=400,
                output_tokens=250,
            ),
        )

    async def aclose(self) -> None:
        pass


async def _reference_challenges(case: dict) -> dict[str, str]:
    fixture = _prepare(case)
    retriever = KnowledgeGraphRetriever(fixture.store)
    engine = HybridInferenceEngine(retriever, FabricatedReferenceClient())
    result = await engine.evaluate(SCOPE, authority=fixture.authority, current=fixture.current)
    assert len(result.rules.confirmed) == len(result.matches) == 1
    assert not result.hypotheses and not result.counterevidence
    expected = {
        index: name for index, (name, _, _) in enumerate(FabricatedReferenceClient.fields, start=1)
    }
    actual = {expected[item.proposal_index]: item.reason.value for item in result.rejected}
    assert actual == {
        "claim": "unknown_reference",
        "entity": "unknown_reference",
        "value": "unknown_reference",
        "candidate": "unknown_reference",
        "predicate": "unsupported_predicate",
    }, actual
    return actual


def _measure(rows: list[tuple[Output, dict]]) -> dict:
    result = {}
    for mode in ("confirmed", "potential"):
        result[mode] = _metrics(
            [
                (
                    [row for row in output.predictions if row.mode == mode],
                    {
                        **case,
                        "expected": [row for row in case["expected"] if row["mode"] == mode],
                    },
                )
                for output, case in rows
            ]
        )
    tp = fp = fn = 0
    for output, case in rows:
        expected = {frozenset(labels) for labels in case.get("counterevidence", ())}
        tp += len(output.counterevidence & expected)
        fp += len(output.counterevidence - expected)
        fn += len(expected - output.counterevidence)
    seconds = sorted(output.seconds for output, _ in rows)
    result["counterevidence"] = {"tp": tp, "fp": fp, "fn": fn}
    result["diagnostic_counts"] = dict(
        Counter(issue for output, _ in rows for issue in output.gaps)
    )
    result["cost"] = {
        "calls": sum(output.calls for output, _ in rows),
        "input_tokens": sum(output.input_tokens or 0 for output, _ in rows),
        "output_tokens": sum(output.output_tokens or 0 for output, _ in rows),
        "calls_without_usage": sum(
            output.calls
            for output, _ in rows
            if output.input_tokens is None or output.output_tokens is None
        ),
        "wall_seconds": sum(seconds),
        "median_seconds": median(seconds),
        "p95_seconds": seconds[ceil(len(seconds) * 0.95) - 1],
    }
    return result


async def _evaluate(settings: OllamaSettings, cases: list[dict]) -> dict:
    started = perf_counter()
    rows = {name: [] for name in METHODS}
    diagnostics = []
    async with OllamaClient(settings) as client:
        for case in cases:
            outputs, diagnostic = await _run_case(client, case)
            for name, output in outputs.items():
                rows[name].append((output, case))
            diagnostics.append(diagnostic)
            print(f"{case['id']} {diagnostic['coverage']}", file=sys.stderr, flush=True)
    return {
        "model": settings.model,
        "python": platform.python_version(),
        "cases": len(cases),
        "wall_seconds": perf_counter() - started,
        "methods": {
            name: {
                "all": _measure(entries),
                "groups": {
                    group: _measure(
                        [(output, case) for output, case in entries if case["group"] == group]
                    )
                    for group in sorted({case["group"] for case in cases})
                },
            }
            for name, entries in rows.items()
        },
        "diagnostics": diagnostics,
        "fabricated_reference_challenges": (
            await _reference_challenges(cases[0]) if cases[0]["id"] == "orchid-maintenance" else {}
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", help="Preinstalled local Ollama model tag")
    parser.add_argument("--case", action="append", help="Run only the named case, repeatable")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    settings = OllamaSettings.from_env()
    if args.model:
        settings = OllamaSettings.model_validate({**settings.model_dump(), "model": args.model})
    cases = json.loads(CASES.read_text(encoding="utf-8"))
    if args.case:
        known = {case["id"] for case in cases}
        if missing := set(args.case) - known:
            parser.error(f"unknown cases {', '.join(sorted(missing))}")
        cases = [case for case in cases if case["id"] in args.case]
    report = json.dumps(asyncio.run(_evaluate(settings, cases)), ensure_ascii=False, indent=2)
    if args.output:
        args.output.write_text(report + "\n", encoding="utf-8")
    else:
        print(report)


if __name__ == "__main__":
    main()
