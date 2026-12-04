"""Compare frozen and current extraction on identical synthetic Ollama responses and live runs."""

import argparse
import asyncio
import hashlib
import json
from collections import Counter
from contextlib import nullcontext
from datetime import UTC, datetime
from pathlib import Path

from demo_extraction import make_input
from evaluate_extraction import equal, gold, hybrid_predictions, metrics, raw_predictions, summarize
from extraction_cases import (
    LEGACY_CASES,
    PHASE55_CASES,
    PHASE57_CASES,
    PUBLIC_CASES,
    load_cases,
    load_phase55_cases,
    load_phase57_cases,
)

from security_engine.core import extraction, llm

ERROR_TYPES = {
    getattr(llm, name).__name__: getattr(llm, name)
    for name in llm.__all__
    if isinstance(getattr(llm, name), type) and issubclass(getattr(llm, name), llm.LLMError)
}


def request_digest(request, response_model) -> str:
    schema = json.dumps(response_model.model_json_schema(), sort_keys=True)
    return hashlib.sha256((request.model_dump_json() + schema).encode()).hexdigest()


class RecordingClient:
    def __init__(self, client):
        self.client = client
        self.calls: list[dict] = []

    async def generate(self, request, response_model):
        record = {"request_sha256": request_digest(request, response_model)}
        self.calls.append(record)
        try:
            response = await self.client.generate(request, response_model)
        except llm.LLMError as error:
            record["error"] = type(error).__name__
            record["arguments"] = [
                getattr(error, key) for key in ("stage", "status_code") if hasattr(error, key)
            ]
            raise
        record["output"] = response.model_dump(mode="json")
        return response


class ReplayClient:
    def __init__(self, calls):
        self.calls = iter(calls)

    async def generate(self, request, response_model):
        record = next(self.calls, None)
        if record is None or record["request_sha256"] != request_digest(request, response_model):
            raise ValueError("Recorded request or response schema differs from current invocation")
        if "error" in record:
            raise ERROR_TYPES[record["error"]](*record["arguments"])
        return llm.LLMResponse[response_model].model_validate_json(json.dumps(record["output"]))

    def assert_exhausted(self):
        if next(self.calls, None) is not None:
            raise ValueError("Recorded invocation was not replayed")


async def evaluate(cases, *, capture=None, replay=None):
    settings = llm.OllamaSettings.from_env()
    started_at = datetime.now(UTC)
    source_hashes = {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(Path(extraction.__file__).parent.glob("*.py"))
    }
    rows = []
    provider = llm.OllamaClient(settings) if replay is None else nullcontext()
    async with provider as live:
        for case in cases:
            if replay is None:
                client = RecordingClient(live) if capture is not None else live
            else:
                record = replay[case.id]
                if record["model"] != settings.model:
                    raise ValueError("Recorded model differs from configured model")
                client = ReplayClient(record["calls"])
            result, trace = await extraction.InformationAnalyzer(client).analyze_with_trace(
                make_input(case.text), capture_raw=True
            )
            if replay is not None:
                client.assert_exhausted()

            expected = gold(case)
            predicted, evidence_errors = hybrid_predictions(
                result,
                trace,
                entity_level=case.split.startswith("phase57-"),
                subject_offsets=case.subject_offsets,
            )
            raw, raw_evidence_errors = raw_predictions(case, trace)
            row = {
                "id": case.id,
                "split": case.split,
                "status": result.status.value,
                "llm_calls": trace.llm_calls,
                "llm_seconds": sum(chunk.elapsed_seconds for chunk in trace.chunks),
                "entities": len(result.entities),
                "mentions": len(result.mentions),
                "rejections": dict(Counter(item.reason for item in trace.rejections)),
                "candidate_errors": dict(
                    Counter(item.category for item in trace.rejections if item.category)
                ),
                "raw_counts": metrics(expected, raw),
                "raw_evidence_errors": raw_evidence_errors,
                "false_positives": {
                    key: sorted((predicted[key] - expected[key]).elements()) for key in expected
                },
                "false_negatives": {
                    key: sorted((expected[key] - predicted[key]).elements()) for key in expected
                },
                "hybrid": {
                    "counts": metrics(expected, predicted),
                    "seconds": trace.elapsed_seconds,
                    "evidence_errors": evidence_errors,
                    "exact": equal(expected, predicted),
                    "complete_exact": result.status.value == "success"
                    and equal(expected, predicted)
                    and not evidence_errors,
                },
            }
            rows.append(row)
            if capture is not None:
                json.dump(
                    {"id": case.id, "model": settings.model, "calls": client.calls},
                    capture,
                    ensure_ascii=False,
                )
                capture.write("\n")
                capture.flush()
            print(f"{case.id} {row['status']} {trace.elapsed_seconds:.3f}s", flush=True)

    splits = {}
    for split in sorted({row["split"] for row in rows}):
        group = [row for row in rows if row["split"] == split]
        candidate_errors = Counter()
        for row in group:
            candidate_errors.update(row["candidate_errors"])
        splits[split] = {
            **summarize(group, "hybrid"),
            "status_counts": dict(Counter(row["status"] for row in group)),
            "partial_rate": sum(row["status"] == "partial" for row in group) / len(group),
            "llm_seconds": sum(row["llm_seconds"] for row in group),
            "candidate_errors": candidate_errors,
        }
    return {
        "mode": "replay" if replay is not None else "live",
        "started_at": started_at.isoformat(),
        "model": settings.model,
        "data_sha256": {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (PHASE55_CASES, PUBLIC_CASES, LEGACY_CASES, *PHASE57_CASES)
        },
        "analysis_source_sha256": source_hashes,
        "splits": splits,
        "cases": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new report file")
    phase55 = ("final", "phase55-development", "phase55-evaluation")
    phase57 = ("phase57-development", "phase57-evaluation")
    parser.add_argument("--split", action="append", choices=(*phase55, *phase57))
    parser.add_argument("--case", action="append", help="subset by synthetic case ID")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--capture", type=Path, help="new isolated synthetic-response JSONL file")
    mode.add_argument("--replay", type=Path, help="existing synthetic-response JSONL file")
    args = parser.parse_args()
    cases = tuple(
        case
        for case in (*load_phase55_cases(), *load_cases(), *load_phase57_cases())
        if case.split in (args.split or phase55) and (args.case is None or case.id in args.case)
    )
    if not cases or (args.case and {case.id for case in cases} != set(args.case)):
        parser.error("no matching cases")

    replay = None
    if args.replay:
        with args.replay.open(encoding="utf-8") as stream:
            replay = {record["id"]: record for line in stream if (record := json.loads(line))}
        missing = {case.id for case in cases} - replay.keys()
        if missing:
            parser.error(f"missing replay cases: {', '.join(sorted(missing))}")

    with (
        args.output.open("x", encoding="utf-8") as output,
        args.capture.open("x", encoding="utf-8") if args.capture else nullcontext() as capture,
    ):
        report = asyncio.run(evaluate(cases, capture=capture, replay=replay))
        json.dump(report, output, ensure_ascii=False, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
