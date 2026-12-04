"""Compare LLM-only and hybrid extraction on the same sequential local Ollama responses."""

import argparse
import asyncio
import hashlib
import json
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from platform import machine
from statistics import median
from time import perf_counter

from demo_extraction import make_input
from extraction_cases import LEGACY_CASES, PUBLIC_CASES, Case, load_cases

from security_engine.core import extraction
from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.extraction.vocabulary import (
    VALUE_TYPES,
    normalize_predicate,
    normalize_type,
)
from security_engine.core.llm import OllamaClient, OllamaSettings
from security_engine.core.models import EntityReference

CATEGORIES = (
    "entities",
    "attributes",
    "relations",
    "attributes_state",
    "relations_state",
    "claims_state",
)


def score_value(value: str) -> str:
    """Use the same presentation-independent scoring for both prediction streams."""
    amount = re.fullmatch(r"(\d{1,3}(?:,\d{3})+|\d+)\s*원", value)
    if amount:
        return amount[1].replace(",", "")
    date = re.fullmatch(r"(\d{4})년\s*(\d{1,2})월\s*(\d{1,2})일", value)
    if date:
        year, month, day = map(int, date.groups())
        return f"{year:04}-{month:02}-{day:02}"
    return value


def counters(entities, attributes, relations) -> dict[str, Counter]:
    attribute_state = Counter(attributes)
    relation_state = Counter(relations)
    return dict(
        zip(
            CATEGORIES,
            (
                Counter(entities),
                Counter(row[:3] for row in attributes),
                Counter(row[:3] for row in relations),
                attribute_state,
                relation_state,
                Counter({("attribute", *key): count for key, count in attribute_state.items()})
                + Counter({("relation", *key): count for key, count in relation_state.items()}),
            ),
            strict=True,
        )
    )


def gold(case: Case) -> dict[str, Counter]:
    return counters(case.entities, case.attributes, case.relations)


def apply_legacy_scope(predictions: dict[str, Counter]) -> None:
    # Phase 4 gold describes named teams and devices and leaves standalone values
    # unannotated. Attributes still score the values as objects.
    predictions["entities"] = Counter(
        {key: count for key, count in predictions["entities"].items() if key[1] not in VALUE_TYPES}
    )


def _claim_key(item, target: str) -> tuple:
    return (
        item.subject,
        normalize_predicate(item.predicate) or item.predicate,
        target,
        item.polarity,
        item.certainty,
        item.is_hypothetical,
    )


def _locations(text: str, quote: str) -> tuple[int, ...]:
    return tuple(match.start() for match in re.finditer(f"(?={re.escape(quote)})", text))


def _locate(text, quote, start, window, issues) -> int | None:
    if start is not None:
        if 0 <= start < len(text) and text.startswith(quote, start):
            return window + start
        issues["wrong_offset"] += 1
        return None
    matches = _locations(text, quote)
    if len(matches) == 1:
        return window + matches[0]
    issues["ambiguous_text" if matches else "missing_text"] += 1
    return None


def raw_predictions(case: Case, trace) -> tuple[dict[str, Counter], Counter]:
    entities, attributes, relations = [], [], []
    issues = Counter()
    seen_chunks: dict[tuple, int] = {}

    def add(bucket, item, position, window):
        # Retain repeated predictions emitted within the same request.
        key = id(bucket), item, position
        if position is None or seen_chunks.setdefault(key, window) == window:
            bucket.append(item)

    for chunk in trace.chunks:
        if chunk.raw is None:
            continue
        text = case.text[chunk.start : chunk.end]
        output = chunk.raw

        for item in output.entities:
            position = _locate(text, item.name, item.start, chunk.start, issues)
            add(
                entities,
                (item.name, normalize_type(item.type) or item.type),
                position,
                chunk.start,
            )
        names = {item.name for item in output.entities}
        for bucket, items in ((attributes, output.attributes), (relations, output.relations)):
            for item in items:
                relation = bucket is relations
                target = item.object if relation else item.value
                position = _locate(text, item.evidence, item.start, chunk.start, issues)
                if item.subject not in names or (relation and target not in names):
                    issues["missing_reference"] += 1
                if item.subject not in item.evidence or target not in item.evidence:
                    issues["component_outside_quote"] += 1
                add(
                    bucket,
                    _claim_key(item, target if relation else score_value(target)),
                    position,
                    chunk.start,
                )

    return counters(entities, attributes, relations), issues


def hybrid_predictions(
    result, trace, *, entity_level: bool = False, subject_offsets: tuple[tuple[str, int], ...] = ()
) -> tuple[dict[str, Counter], Counter]:
    text = result.input.text
    entities = [
        (text[item.source_span.start : item.source_span.end], item.entity_type)
        for item in result.mentions
    ]
    mentions = {item.mention_id: item.source_span for item in result.mentions}
    references = {
        entity.entity_id: [mentions[key] for key in entity.mention_ids]
        for entity in result.entities
    }
    if entity_level:
        entities = [
            (text[span.start : span.end], item.entity_type)
            for item in result.entities
            for span in references[item.entity_id][:1]
        ]
    errors = Counter()
    spans = [*mentions.values(), *(span for s in result.statements for span in s.source_spans)]
    for span in spans:
        if span.input_id != result.input.input_id or not 0 <= span.start < span.end <= len(text):
            errors["invalid_span"] += 1

    def enclosed(span, evidence):
        return any(item.start <= span.start < span.end <= item.end for item in evidence)

    def entity_name(reference, evidence):
        names = references[reference.entity_id]
        supported = [span for span in names if enclosed(span, evidence)]
        if not supported:
            errors["component_outside_quote"] += 1
        if entity_level:
            return text[names[0].start : names[0].end]
        return " / ".join(dict.fromkeys(text[s.start : s.end] for s in (supported or names)))

    attributes, relations = [], []
    expected_subject_starts = dict(subject_offsets)
    for statement in result.statements:
        evidence = statement.source_spans
        subject = entity_name(statement.subject, evidence)
        if statement.predicate in expected_subject_starts and not any(
            span.start == expected_subject_starts[statement.predicate] and enclosed(span, evidence)
            for span in references[statement.subject.entity_id]
        ):
            errors["wrong_subject_occurrence"] += 1
        is_relation = isinstance(statement.object, EntityReference)
        if is_relation:
            value = entity_name(statement.object, evidence)
        else:
            target = statement.object.value
            value = score_value(str(target))
            supported = any(str(target) in text[span.start : span.end] for span in evidence) or any(
                item.normalized_value == target and enclosed(item.source_span, evidence)
                for item in trace.normalizations
            )
            if not supported:
                errors["component_outside_quote"] += 1
        row = (
            subject,
            statement.predicate,
            value,
            statement.polarity,
            statement.certainty,
            statement.is_hypothetical,
        )
        (relations if is_relation else attributes).append(row)
    return counters(entities, attributes, relations), errors


def metrics(expected, predicted) -> dict:
    counts = {}
    for key in CATEGORIES:
        tp = sum((expected[key] & predicted[key]).values())
        counts[key] = {
            "tp": tp,
            "predicted": sum(predicted[key].values()),
            "gold": sum(expected[key].values()),
        }
    return counts


def prf(counts) -> dict:
    tp, predicted, gold_count = (counts[key] for key in ("tp", "predicted", "gold"))
    return {
        **counts,
        "precision": tp / predicted if predicted else None,
        "recall": tp / gold_count if gold_count else None,
        "f1": 2 * tp / (predicted + gold_count) if predicted + gold_count else None,
    }


def equal(expected, predicted) -> bool:
    return all(expected[key] == predicted[key] for key in CATEGORIES)


def summarize(rows, method) -> dict:
    views = [row[method] for row in rows]
    counts = {
        key: prf(
            {
                field: sum(view["counts"][key][field] for view in views)
                for field in ("tp", "predicted", "gold")
            }
        )
        for key in CATEGORIES
    }
    errors = Counter()
    for view in views:
        errors.update(view["evidence_errors"])
    return {
        "metrics": counts,
        "evidence_errors": errors,
        "exact": sum(view["exact"] for view in views),
        "complete_exact": sum(view["complete_exact"] for view in views),
        "cases": len(views),
        "seconds": sum(view["seconds"] for view in views),
        "median_case_seconds": median(view["seconds"] for view in views),
        "llm_calls": sum(row["llm_calls"] for row in rows),
    }


class TimedClient:
    def __init__(self, client):
        self.client = client
        self.seconds = 0.0

    async def generate(self, request, response_model):
        start = perf_counter()
        try:
            return await self.client.generate(request, response_model)
        finally:
            self.seconds += perf_counter() - start

    async def aclose(self):
        await self.client.aclose()


async def measure(cases: tuple[Case, ...], *, progress=None) -> dict:
    settings = OllamaSettings.from_env()
    started_at = datetime.now(UTC)
    source_hashes = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(Path(extraction.__file__).parent.glob("*.py"))
    }
    rows = []
    async with OllamaClient(settings) as client:
        timed = TimedClient(client)
        analyzer = InformationAnalyzer(timed)
        for case in cases:
            timed.seconds = 0.0
            result, trace = await analyzer.analyze_with_trace(
                make_input(case.text), capture_raw=True
            )
            expected = gold(case)
            raw, raw_errors = raw_predictions(case, trace)
            hybrid, hybrid_errors = hybrid_predictions(result, trace)
            if case.split == "legacy":
                apply_legacy_scope(raw)
                apply_legacy_scope(hybrid)
            llm_complete = not any(chunk.error for chunk in trace.chunks)
            row = {
                "id": case.id,
                "split": case.split,
                "tags": case.tags,
                "status": result.status.value,
                "issues": [item.value for item in result.issues],
                "llm_calls": trace.llm_calls,
                "chunk_coordinates": [[chunk.start, chunk.end] for chunk in trace.chunks],
                "chunk_errors": [chunk.error for chunk in trace.chunks if chunk.error],
                "chunk_metadata": [
                    chunk.metadata.model_dump(mode="json") if chunk.metadata else None
                    for chunk in trace.chunks
                ],
                "chunk_wall_seconds": [chunk.elapsed_seconds for chunk in trace.chunks],
                "rejections": dict(Counter(item.reason for item in trace.rejections)),
                "llm_only": {
                    "counts": metrics(expected, raw),
                    "evidence_errors": raw_errors,
                    "seconds": timed.seconds,
                    "exact": equal(expected, raw),
                    "complete_exact": llm_complete and equal(expected, raw) and not raw_errors,
                },
                "hybrid": {
                    "counts": metrics(expected, hybrid),
                    "evidence_errors": hybrid_errors,
                    "seconds": trace.elapsed_seconds,
                    "exact": equal(expected, hybrid),
                    "complete_exact": result.status.value == "success"
                    and equal(expected, hybrid)
                    and not hybrid_errors,
                },
            }
            rows.append(row)
            if progress is not None:
                progress(row)
    splits = {row["split"] for row in rows}
    return {
        "model": settings.model,
        "started_at": started_at.isoformat(),
        "machine": machine(),
        "benchmark_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "analysis_source_sha256": source_hashes,
        "data_sha256": {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (PUBLIC_CASES, LEGACY_CASES)
        },
        "splits": {
            split: {
                method: summarize([row for row in rows if row["split"] == split], method)
                for method in ("llm_only", "hybrid")
            }
            for split in sorted(splits)
        },
        "cases": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=("development", "legacy", "final", "all"), default="all")
    parser.add_argument("--case", action="append", help="특정 합성 사례만 실행")
    parser.add_argument("--output", type=Path, required=True, help="새 JSON 결과 경로")
    args = parser.parse_args()
    cases = tuple(
        case
        for case in load_cases()
        if (args.split == "all" or case.split == args.split)
        and (args.case is None or case.id in args.case)
    )
    if not cases or (args.case is not None and {case.id for case in cases} != set(args.case)):
        parser.error("no matching cases")
    with args.output.open("x", encoding="utf-8") as handle:

        def progress(row):
            print(f"{row['id']} {row['status']} {row['hybrid']['seconds']:.3f}s", flush=True)

        result = asyncio.run(measure(cases, progress=progress))
        json.dump(result, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


if __name__ == "__main__":
    main()
