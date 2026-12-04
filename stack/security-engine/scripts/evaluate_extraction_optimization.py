"""Compare local extraction variants on the repository's synthetic inputs."""

import argparse
import asyncio
import json
from base64 import b64decode, b64encode
from collections import Counter, defaultdict
from collections.abc import Callable
from hashlib import sha256
from math import ceil
from pathlib import Path
from statistics import median
from time import perf_counter

from demo_extraction import make_input
from evaluate_extraction import gold, hybrid_predictions, metrics, prf, raw_predictions, score_value
from evaluate_extraction_schema import CASES as SCHEMA_CASES
from evaluate_extraction_schema import MODELS
from evaluate_phase55 import ERROR_TYPES
from extraction_cases import PHASE57_CASES, _read_cases

from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import (
    LLMError,
    LLMGenerationInterruptedError,
    OllamaClient,
    OllamaSettings,
)
from security_engine.core.llm.ollama import _decode_envelope, _get_content, _get_metadata
from security_engine.core.models import EntityReference

_HERE = Path(__file__).parent
_CASE_FILES = {
    "phase57-development": PHASE57_CASES[0],
    "phase57-evaluation": PHASE57_CASES[1],
    "schema": SCHEMA_CASES,
    "holdout": _HERE / "extraction_optimization_holdout.json",
    "internal-analysis-v17": _HERE / "internal_analysis_v17_evaluation.json",
}
_RISK_PREDICATES = ("operates", "scheduled_for", "responsible_for", "evaluation")


class ObservedOllama(OllamaClient):
    """Record bounded response metadata and optionally replay local synthetic runs."""

    def __init__(self, settings, *, captured=None, cold=False, options=None):
        super().__init__(settings)
        self.calls = []
        self.captured = iter(captured) if captured is not None else None
        self.cold = cold
        self.options = options or {}
        self.attempts = 0

    async def generate(self, request, response_model):
        self.attempts += 1
        return await super().generate(request, response_model)

    async def _exchange(self, method, path, content=None):
        if path != "/api/chat":
            if self.captured is not None:
                return b'{"version":"0.40.19"}'
            return await super()._exchange(method, path, content)
        if self.cold or self.options:
            payload = json.loads(content)
            payload["options"].update(self.options)
            if self.cold:
                payload["keep_alive"] = 0
            content = json.dumps(payload, ensure_ascii=False).encode()
        request_hash = sha256(content).hexdigest()
        call = {"request_sha256": request_hash}
        self.calls.append(call)
        started = perf_counter()
        if self.captured is None:
            try:
                body = await super()._exchange(method, path, content)
            except (LLMError, asyncio.CancelledError) as error:
                call["error"] = (
                    type(error).__name__ if isinstance(error, LLMError) else "LLMTimeoutError"
                )
                call["error_arguments"] = (
                    [
                        getattr(error, name)
                        for name in ("stage", "status_code")
                        if hasattr(error, name)
                    ]
                    if isinstance(error, LLMError)
                    else ["total"]
                )
                call["finish"] = "transport_error"
                raise
            finally:
                call["seconds"] = perf_counter() - started
        else:
            stored = next(self.captured, None)
            if not stored or stored["request_sha256"] != request_hash:
                raise ValueError("Recorded request differs from the current request")
            if "error" in stored:
                call.update(stored)
                raise ERROR_TYPES[stored["error"]](*stored["error_arguments"])
            if "response" in stored:
                body = stored["response"].encode()
            elif "response_base64" in stored:
                body = b64decode(stored["response_base64"], validate=True)
            else:
                raise ValueError("The capture has neither a response nor a transport error")
            call["seconds"] = stored["seconds"]
        try:
            call["response"] = body.decode()
        except UnicodeDecodeError:
            call["response_base64"] = b64encode(body).decode("ascii")
        try:
            envelope = _decode_envelope(body)
            model = self._settings.model
            _get_content(envelope, f"{model}:local")
            metadata = _get_metadata(envelope, model, call["seconds"])
            reason = envelope.get("done_reason")
            call["finish"] = reason if reason in ("stop", "length") else "other"
            call["tokens"] = metadata.model_dump(exclude={"model", "elapsed_seconds"})
        except LLMGenerationInterruptedError:
            call["finish"] = "interrupted"
        except LLMError:
            call["finish"] = "invalid_envelope"
        return body

    def assert_exhausted(self):
        if self.captured is not None and next(self.captured, None) is not None:
            raise ValueError("Recorded requests were left unused")


def _span(span):
    return (span.start, span.end)


def _gold_span(span, source):
    start, end = span["start"], span["end"]
    if not 0 <= start < end <= len(source) or source[start:end] != span["text"]:
        raise ValueError("Invalid gold span")
    return (start, end)


def _coordinates(result, row):
    """Score mention occurrences and direct claim evidence independently of surface F1."""
    if "entity_evidence" not in row:
        return {}, {}
    source = result.input.text
    mentions = {item.mention_id: _span(item.source_span) for item in result.mentions}
    predicted_mentions = Counter(
        (item.entity_type, *_span(item.source_span)) for item in result.mentions
    )
    expected_mentions = Counter(
        (label[1], *_gold_span(span, source))
        for label, span in zip(row["entities"], row["entity_evidence"], strict=True)
    )
    refs = {item.entity_id: {mentions[key] for key in item.mention_ids} for item in result.entities}
    reference_counts = Counter()
    matches = Counter()
    used = defaultdict(set)
    for group in ("attribute", "relation"):
        gold_rows = []
        for label, claim in zip(row[f"{group}s"], row[f"{group}_evidence"], strict=True):
            gold_rows.append(
                (
                    label,
                    tuple(
                        tuple(_gold_span(span, source) for span in option)
                        for option in (claim["evidence"], *claim.get("evidence_alternatives", ()))
                    ),
                    _gold_span(claim["subject"], source),
                    _gold_span(claim["object"], source),
                )
            )
        reference_counts[f"{group}_gold"] = len(gold_rows)
        for claim in result.statements:
            relation = isinstance(claim.object, EntityReference)
            if relation != (group == "relation"):
                continue
            reference_counts[f"{group}_predicted"] += 1
            evidence = tuple(map(_span, claim.source_spans))
            for index, (label, contexts, subject, obj) in enumerate(gold_rows):
                if index in used[group] or label[1] != claim.predicate:
                    continue
                object_match = (
                    obj in refs[claim.object.entity_id]
                    if relation
                    else score_value(str(claim.object.value)) == label[2]
                )
                if subject not in refs[claim.subject.entity_id] or not object_match:
                    continue
                if not all(
                    any(left <= start < end <= right for left, right in evidence)
                    for start, end in (subject, obj)
                ):
                    continue
                used[group].add(index)
                matches["argument_occurrences"] += 1
                if evidence in contexts:
                    matches["exact_evidence"] += 1
                if any(
                    all(
                        any(left <= start < end <= right for left, right in evidence)
                        for start, end in context
                    )
                    for context in contexts
                ):
                    matches["evidence_coverage"] += 1
                matches["polarity"] += label[3] == claim.polarity
                matches["certainty"] += label[4] == claim.certainty
                matches["hypothetical"] += label[5] == claim.is_hypothetical
                break
    return (
        {
            "tp": (expected_mentions & predicted_mentions).total(),
            "gold": expected_mentions.total(),
            "predicted": predicted_mentions.total(),
        },
        reference_counts + matches,
    )


def _recovery_counts(result, trace, expected):
    remaining = expected["claims_state"].copy()
    mentions = {
        item.mention_id: result.input.text[item.source_span.start : item.source_span.end]
        for item in result.mentions
    }
    names = {item.entity_id: mentions[item.mention_ids[0]] for item in result.entities}
    recovered = Counter(
        (item.source_span, item.kind) for item in trace.findings if item.disposition == "recovered"
    )
    counts = Counter()
    for item in result.statements:
        relation = isinstance(item.object, EntityReference)
        kind = "relation" if relation else "attribute"
        if not any(recovered[span, kind] for span in item.source_spans):
            continue
        target = names[item.object.entity_id] if relation else score_value(str(item.object.value))
        key = (
            kind,
            names[item.subject.entity_id],
            item.predicate,
            target,
            item.polarity,
            item.certainty,
            item.is_hypothetical,
        )
        if remaining[key]:
            remaining[key] -= 1
            counts["gold_recovered"] += 1
        else:
            counts["outside_gold_recovered"] += 1
    return counts


def _out_of_scope(result, annotation, predicted):
    """Audit exact excluded labels independently of the proposed discourse state."""
    mentions = {_span(item.source_span) for item in result.mentions}
    expected, emitted = Counter(), Counter()
    for item in annotation.get("outside_scope", ()):
        kind = item["kind"]
        reason = item["reason"]
        expected[reason] += 1
        if kind == "entity":
            found = _gold_span(item["entity_evidence"], result.input.text) in mentions
        else:
            found = tuple(item["target"][:3]) in predicted[f"{kind}s"]
        if found:
            emitted[reason] += 1
    return expected, emitted


def _counts(expected, predicted):
    counts = metrics(expected, predicted)
    for predicate in _RISK_PREDICATES:
        wanted = Counter(
            {key: val for key, val in expected["claims_state"].items() if key[2] == predicate}
        )
        proposed = Counter(
            {key: val for key, val in predicted["claims_state"].items() if key[2] == predicate}
        )
        counts[predicate] = {
            "tp": (wanted & proposed).total(),
            "predicted": proposed.total(),
            "gold": wanted.total(),
        }
    return counts


def _summarize(rows):
    def counts(key):
        return sum((Counter(row[key]) for row in rows), Counter())

    seconds = sorted(row["seconds"] for row in rows)
    calls = [call for row in rows for call in row["calls"]]
    raw_counts = _sum_metrics(rows, "raw_counts")
    hybrid_counts = _sum_metrics(rows, "counts")
    mention_counts = counts("mention_coordinates")
    candidate_counts = counts("invalid_candidates")
    structural_errors = sum(row["schema_error_calls"] for row in rows)
    return {
        "cases": len(rows),
        "metrics": hybrid_counts,
        "raw_metrics": raw_counts,
        "mention_coordinates": prf(
            {key: mention_counts[key] for key in ("tp", "predicted", "gold")}
        ),
        "claim_coordinates": counts("claim_coordinates"),
        "coordinate_errors": counts("coordinate_errors"),
        "raw_coordinate_errors": counts("raw_coordinate_errors"),
        "status": Counter(row["status"] for row in rows),
        "rejections": counts("rejections"),
        "invalid_candidates": candidate_counts,
        "out_of_scope_gold": counts("out_of_scope_gold"),
        "out_of_scope_emitted": counts("out_of_scope_emitted"),
        "schema_error_calls": structural_errors,
        "retained_candidates": sum(row["retained_candidates"] for row in rows),
        "schema_error_rate": structural_errors / len(calls) if calls else None,
        "recovered": counts("recovered"),
        "false_discovery_claims": hybrid_counts["claims_state"]["predicted"]
        - hybrid_counts["claims_state"]["tp"],
        "missed_claims": hybrid_counts["claims_state"]["gold"]
        - hybrid_counts["claims_state"]["tp"],
        "finish": Counter(call.get("finish", "unobserved") for call in calls),
        "calls": sum(row["llm_calls"] for row in rows),
        "retries": sum(row["retries"] for row in rows),
        "tokens": {
            key: sum((call.get("tokens") or {}).get(key) or 0 for call in calls)
            for key in ("input_tokens", "output_tokens", "cached_input_tokens")
        },
        "calls_with_tokens": sum("tokens" in call for call in calls),
        "ollama_stage_seconds": {
            key.removesuffix("_ns"): sum((call.get("tokens") or {}).get(key) or 0 for call in calls)
            / 1_000_000_000
            for key in ("load_duration_ns", "prompt_eval_duration_ns", "eval_duration_ns")
        },
        "p50_seconds": median(seconds),
        "p95_seconds": seconds[ceil(0.95 * len(seconds)) - 1],
    }


def _sum_metrics(rows, key):
    return {
        category: prf(
            {
                field: sum(row[key][category][field] for row in rows)
                for field in ("tp", "predicted", "gold")
            }
        )
        for category in rows[0][key]
    }


async def evaluate(cases, model, args, emit, captures, *, factory: Callable = InformationAnalyzer):
    for repeat in range(args.repeat):
        for case, annotation in cases:
            stored = captures.get((model, case.id, repeat))
            if args.replay and stored is None:
                raise ValueError(f"Missing recorded case {case.id} for {model}")
            options = {"num_predict": args.num_predict} if args.num_predict != 512 else None
            async with ObservedOllama(
                OllamaSettings(model=model), captured=stored, cold=args.cold, options=options
            ) as client:
                result, trace = await factory(client).analyze_with_trace(
                    make_input(case.text), capture_raw=True
                )
                client.assert_exhausted()
            expected = gold(case)
            predicted, final_errors = hybrid_predictions(
                result,
                trace,
                entity_level="entity_evidence" not in annotation,
                subject_offsets=case.subject_offsets,
            )
            raw, raw_errors = raw_predictions(case, trace)
            mention_spans, claim_spans = _coordinates(result, annotation)
            outside, outside_emitted = _out_of_scope(result, annotation, predicted)
            row = {
                "model": model,
                "id": case.id,
                "split": case.split,
                "repeat": repeat,
                "status": result.status.value,
                "seconds": trace.elapsed_seconds,
                "analyzer_version": result.metadata.analyzer_version,
                "llm_calls": max(trace.llm_calls, client.attempts),
                "retries": max(0, client.attempts - trace.llm_calls),
                "calls": [
                    {
                        key: value
                        for key, value in call.items()
                        if key not in {"response", "response_base64"}
                    }
                    for call in client.calls
                ],
                "counts": _counts(expected, predicted),
                "raw_counts": _counts(expected, raw),
                "false_positives": sorted(
                    (predicted["claims_state"] - expected["claims_state"]).elements()
                ),
                "false_negatives": sorted(
                    (expected["claims_state"] - predicted["claims_state"]).elements()
                ),
                "mention_coordinates": mention_spans,
                "claim_coordinates": claim_spans,
                "coordinate_errors": final_errors,
                "raw_coordinate_errors": raw_errors,
                "rejections": Counter(item.reason for item in trace.rejections),
                "invalid_candidates": Counter(
                    item.collection for chunk in trace.chunks for item in chunk.invalid_candidates
                ),
                "retained_candidates": sum(
                    len(chunk.raw.entities) + len(chunk.raw.attributes) + len(chunk.raw.relations)
                    for chunk in trace.chunks
                    if chunk.raw is not None
                ),
                "schema_error_calls": sum(
                    chunk.error in {"llm_invalid_schema", "llm_invalid_json"}
                    for chunk in trace.chunks
                ),
                "recovered": _recovery_counts(result, trace, expected),
                "out_of_scope_gold": outside,
                "out_of_scope_emitted": outside_emitted,
            }
            emit(row, client.calls)
            print(f"{model} {case.id} {row['status']} {row['seconds']:.3f}s", flush=True)


def _run(args, cases, factory):
    captures = {}
    if args.replay:
        for line in args.replay.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            captures[row["model"], row["id"], row["repeat"]] = row["calls"]
    rows = []

    def emit(row, calls):
        rows.append(row)
        with args.output.with_suffix(".jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")
        if args.capture:
            info = {key: row[key] for key in ("model", "id", "repeat")}
            with args.capture.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps({**info, "calls": calls}, ensure_ascii=False) + "\n")

    for model in args.model or MODELS:
        asyncio.run(evaluate(cases, model, args, emit, captures, factory=factory))
    summary = defaultdict(dict)
    for model in args.model or MODELS:
        model_rows = [row for row in rows if row["model"] == model]
        for split in dict.fromkeys(row["split"] for row in model_rows):
            summary[model][split] = _summarize([row for row in model_rows if row["split"] == split])
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(
            {
                "mode": "replay" if args.replay else "live",
                "cold": args.cold,
                "num_predict": args.num_predict,
                "variant": args.variant,
                "summaries": summary,
                "rows": rows,
            },
            stream,
            ensure_ascii=False,
            indent=2,
        )
        stream.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", action="append", choices=_CASE_FILES, required=True)
    parser.add_argument("--case", action="append", help="synthetic case ID")
    parser.add_argument("--model", action="append", choices=MODELS)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--num-predict", type=int, choices=(512, 768), default=512)
    parser.add_argument("--cold", action="store_true", help="unload the model after each request")
    parser.add_argument("--repeat", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--variant", default="default")
    storage = parser.add_mutually_exclusive_group()
    storage.add_argument("--capture", type=Path)
    storage.add_argument("--replay", type=Path)
    args = parser.parse_args()
    paths = [args.output, args.output.with_suffix(".jsonl"), args.capture]
    if any(path and path.exists() for path in paths) or len(set(paths)) != len(paths):
        parser.error("report and synthetic capture files must be new and distinct")
    cases = [
        (case, row)
        for split in args.split
        for case, row in zip(
            _read_cases(_CASE_FILES[split]),
            json.loads(_CASE_FILES[split].read_text(encoding="utf-8")),
            strict=True,
        )
        if not args.case or case.id in args.case
    ]
    if not cases or (args.case and {case.id for case, _ in cases} != set(args.case)):
        parser.error("no matching synthetic cases")
    factory = InformationAnalyzer
    if args.variant != "default":
        from extraction_optimization_variants import make_analyzer

        def factory(client):
            return make_analyzer(client, args.variant)

    _run(args, cases, factory)


if __name__ == "__main__":
    main()
