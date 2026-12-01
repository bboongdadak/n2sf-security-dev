"""Measure strict and candidate-level extraction on synthetic local Ollama cases.

Run once per source version. Only counts, fixed codes and timing leave memory.
"""

import argparse
import asyncio
import json
from collections import Counter
from hashlib import sha256
from math import ceil
from pathlib import Path
from statistics import median

from demo_extraction import make_input
from evaluate_extraction import gold, hybrid_predictions, metrics, prf
from extraction_cases import _read_cases
from pydantic import ValidationError

from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.extraction.raw import RawAttribute, RawEntity, RawExtraction, RawRelation
from security_engine.core.extraction.vocabulary import normalize_predicate
from security_engine.core.llm import LLMError, OllamaClient, OllamaSettings
from security_engine.core.llm.ollama import (
    _decode_envelope,
    _get_content,
    _get_metadata,
    _parse_json,
)

CASES = Path(__file__).with_name("extraction_schema_cases.json")
MODELS = ("qwen3:4b-instruct-2507-q4_K_M", "qwen3:1.7b-q4_K_M")
GROUPS = (
    ("entities", RawEntity, 48),
    ("attributes", RawAttribute, 24),
    ("relations", RawRelation, 24),
)


def candidate_key(group, value):
    return group, value.model_dump_json()


def validation_details(errors, parsed, request):
    """Only emit known schema locations, error types and whitespace checks."""
    fields = set().union(*(schema.model_fields for _, schema, _ in GROUPS))
    groups = {name for name, _, _ in GROUPS}
    known = groups | fields
    source = json.loads(json.loads(request)["messages"][1]["content"])["source"]
    details = []
    for error in errors:
        location = error["loc"]
        detail = {
            "location": [
                key if isinstance(key, int) or key in known else "other" for key in location
            ],
            "type": error["type"],
        }
        if (
            len(location) == 3
            and location[0] in {"attributes", "relations"}
            and location[2] == "evidence"
            and error["type"] == "value_error"
        ):
            claim = parsed[location[0]][location[1]]
            evidence = claim["evidence"]
            label = claim.get("predicate")
            detail.update(
                predicate=normalize_predicate(label) if isinstance(label, str) else None,
                empty=not evidence,
                whitespace_only=bool(evidence) and not evidence.strip(),
                leading_whitespace=evidence != evidence.lstrip(),
                trailing_whitespace=evidence != evidence.rstrip(),
                trimmed_quote_occurs=bool(evidence.strip()) and evidence.strip() in source,
            )
        details.append(detail)
    return details


class MeasuredOllama(OllamaClient):
    """Observe the bounded synthetic response at the adapter boundary in memory."""

    async def generate(self, request, response_model):
        self.observations.append({})
        return await super().generate(request, response_model)

    async def _exchange(self, method, path, content=None):
        body = await super()._exchange(method, path, content)
        if path == "/api/chat":
            self.observations[-1] = self.inspect(content, body)
        return body

    def inspect(self, request, body):
        observation = {"request_sha256": sha256(request).hexdigest()}
        try:
            envelope = _decode_envelope(body)
            reason = envelope.get("done_reason")
            observation["finish"] = reason if reason in ("stop", "length") else "other"
            model = self._settings.model
            if envelope.get("model") == f"{model}:local" and not any(
                envelope.get(name) not in (None, "") for name in ("remote_model", "remote_host")
            ):
                metadata = _get_metadata(envelope, model, 0)
                observation["observed_metadata"] = metadata.model_dump(exclude={"elapsed_seconds"})
            received = _get_content(envelope, f"{model}:local")
            if isinstance(received, tuple):
                content, complete = received
                if not complete:
                    return observation
            else:
                content = received
            parsed = _parse_json(content, "json")
        except LLMError:
            return observation

        try:
            RawExtraction.model_validate_json(content, strict=True, extra="forbid")
        except ValidationError as error:
            observation["strict_schema_failure"] = True
            observation["schema_errors"] = validation_details(
                error.errors(include_url=False, include_context=False, include_input=False),
                parsed,
                request,
            )
        if not isinstance(parsed, dict) or parsed.keys() != {name for name, _, _ in GROUPS}:
            return observation
        if any(
            not isinstance(parsed[name], list) or len(parsed[name]) > cap for name, _, cap in GROUPS
        ):
            return observation

        valid = Counter()
        invalid = 0
        for name, schema, _ in GROUPS:
            for item in parsed[name]:
                try:
                    value = schema.model_validate_json(
                        json.dumps(item), strict=True, extra="forbid"
                    )
                except ValidationError:
                    invalid += 1
                else:
                    valid[candidate_key(name, value)] += 1
        return {**observation, "valid": valid, "invalid": invalid}


def measure_chunk(chunk, observation):
    valid = observation.pop("valid", Counter())
    invalid = observation.pop("invalid", 0)
    accepted = Counter(
        candidate_key(group, value)
        for group, _, _ in GROUPS
        for value in getattr(chunk.raw, group, ())
    )
    summary = {
        **observation,
        "error": chunk.error,
        "valid_wire_candidates": valid.total(),
        "invalid_wire_candidates": invalid,
        "valid_candidates_accepted": (valid & accepted).total(),
        "unmatched_candidates_accepted": (accepted - valid).total(),
        "retained_candidates": accepted.total(),
        "has_raw": chunk.raw is not None,
        "diagnostic_input_tokens": chunk.metadata.input_tokens if chunk.metadata else None,
        "diagnostic_output_tokens": chunk.metadata.output_tokens if chunk.metadata else None,
    }
    return summary


def summarize(rows):
    calls = [call for row in rows for call in row["calls"]]
    mixed = [
        call for call in calls if call["invalid_wire_candidates"] and call["valid_wire_candidates"]
    ]
    seconds = sorted(row["seconds"] for row in rows)
    return {
        "cases": len(rows),
        "calls": len(calls),
        "status_counts": Counter(row["status"] for row in rows),
        "strict_schema_failures": sum(call.get("strict_schema_failure", False) for call in calls),
        "schema_diagnostic_calls": sum(call["error"] == "llm_invalid_schema" for call in calls),
        "raw_unavailable": sum(not call["has_raw"] for call in calls),
        "mixed_all_raw_lost": sum(not call["retained_candidates"] for call in mixed),
        "no_final_artifacts": sum(not row["entities"] and not row["statements"] for row in rows),
        "mixed_calls": len(mixed),
        "mixed_valid_candidates": sum(call["valid_wire_candidates"] for call in mixed),
        "mixed_valid_candidates_accepted": sum(call["valid_candidates_accepted"] for call in mixed),
        "invalid_wire_candidates": sum(call["invalid_wire_candidates"] for call in calls),
        "unmatched_candidates_accepted": sum(
            call["unmatched_candidates_accepted"] for call in calls
        ),
        "evidence_checks": sum(row["evidence_checks"] for row in rows),
        "evidence_errors": sum(sum(row["evidence_errors"].values()) for row in rows),
        "metrics": {
            key: prf({field: sum(row["counts"][key][field] for row in rows) for field in counts})
            for key, counts in rows[0]["counts"].items()
        },
        "tokens": {
            field: sum(call.get("observed_metadata", {}).get(field) or 0 for call in calls)
            for field in ("input_tokens", "output_tokens", "cached_input_tokens")
        },
        "calls_with_tokens": sum(
            all(
                call.get("observed_metadata", {}).get(field) is not None
                for field in ("input_tokens", "output_tokens")
            )
            for call in calls
        ),
        "p50_seconds": median(seconds),
        "p95_seconds": seconds[ceil(0.95 * len(seconds)) - 1],
    }


async def evaluate(model, cases):
    rows = []
    async with MeasuredOllama(OllamaSettings(model=model)) as client:
        analyzer = InformationAnalyzer(client)
        for case in cases:
            client.observations = []
            result, trace = await analyzer.analyze_with_trace(
                make_input(case.text), capture_raw=True
            )
            predicted, evidence_errors = hybrid_predictions(
                result, trace, entity_level=True, subject_offsets=case.subject_offsets
            )
            calls = [
                measure_chunk(chunk, observation)
                for chunk, observation in zip(
                    trace.chunks[: trace.llm_calls], client.observations, strict=True
                )
            ]
            row = {
                "id": case.id,
                "status": result.status.value,
                "seconds": trace.elapsed_seconds,
                "calls": calls,
                "entities": len(result.entities),
                "statements": len(result.statements),
                "evidence_checks": len(result.mentions)
                + sum(len(item.source_spans) + 2 for item in result.statements)
                + sum(item.predicate in dict(case.subject_offsets) for item in result.statements),
                "evidence_errors": evidence_errors,
                "counts": metrics(gold(case), predicted),
                "rejections": Counter(item.reason for item in trace.rejections),
            }
            rows.append(row)
            print(f"{model} {case.id} {row['status']} {row['seconds']:.3f}s", flush=True)
    splits = {"all": summarize(rows)}
    for split in dict.fromkeys(case.split for case in cases):
        splits[split] = summarize(
            [row for case, row in zip(cases, rows, strict=True) if case.split == split]
        )
    return {"splits": splits, "cases": rows}


async def run(models, cases):
    return {model: await evaluate(model, cases) for model in models}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", action="append", choices=MODELS)
    parser.add_argument("--case", action="append")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    cases = tuple(case for case in _read_cases(CASES) if not args.case or case.id in args.case)
    if not cases or (args.case and {case.id for case in cases} != set(args.case)):
        parser.error("unknown synthetic case")
    with args.output.open("x", encoding="utf-8") as report:
        results = asyncio.run(run(args.model or MODELS, cases))
        json.dump(
            {"cases_sha256": sha256(CASES.read_bytes()).hexdigest(), "models": results},
            report,
            indent=2,
        )
        report.write("\n")


if __name__ == "__main__":
    main()
