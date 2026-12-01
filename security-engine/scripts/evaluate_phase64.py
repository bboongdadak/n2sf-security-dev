"""Evaluate cross-input entity resolution on independently labelled synthetic histories."""

import argparse
import json
import platform
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from itertools import combinations
from pathlib import Path
from statistics import median
from time import perf_counter_ns
from typing import Literal, TypedDict
from unicodedata import normalize
from uuid import NAMESPACE_URL, UUID, uuid5

from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    CrossInputEntityReference,
    Entity,
    EntityEvidenceKind,
    EntityMention,
    EntityReference,
    ExposureEvent,
    ExposureState,
    Identifier,
    IdentifierNamespace,
    IdentityAuthoritySnapshot,
    InputContext,
    InputData,
    InputDirection,
    PendingExposure,
    ScopeKey,
    SourceSpan,
    Statement,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
    VerifiedIdentifier,
)
from security_engine.engines.aggregation import EntityResolver
from security_engine.storage import InMemoryEvidenceStore

CASES = Path(__file__).with_name("phase64_evaluation_cases.json")
NOW = datetime(2026, 1, 1, tzinfo=UTC)
SCOPE = ScopeKey(
    organization_id="synthetic-organization",
    principal_id="synthetic-principal",
    session_id="synthetic-session",
    recipient_scope_id="synthetic-recipient",
)
type Pair = tuple[UUID, UUID]


class _RequiredRecord(TypedDict):
    names: list[str]
    identity: str


class _Record(_RequiredRecord, total=False):
    type: str
    scope_variant: Literal["organization_id", "principal_id", "session_id", "recipient_scope_id"]
    ids: list[tuple[str | None, str, str, bool]]
    context: tuple[str, str]


class _Case(TypedDict):
    id: str
    records: list[_Record]


@dataclass(frozen=True)
class _Scenario:
    name: str
    store: InMemoryEvidenceStore
    authorities: dict[ScopeKey, IdentityAuthoritySnapshot]
    focus: frozenset[UUID]
    truth: frozenset[Pair]


@dataclass(frozen=True)
class _Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    def __add__(self, other: "_Counts") -> "_Counts":
        return _Counts(
            self.tp + other.tp, self.fp + other.fp, self.fn + other.fn, self.tn + other.tn
        )

    def metrics(self) -> dict[str, float | None]:
        return {
            "precision": _ratio(self.tp, self.tp + self.fp),
            "recall": _ratio(self.tp, self.tp + self.fn),
            "f1": _ratio(2 * self.tp, 2 * self.tp + self.fp + self.fn),
            "false_merge_rate": _ratio(self.fp, self.tp + self.fp),
            "missed_merge_rate": _ratio(self.fn, self.tp + self.fn),
        }


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _pairs(ids: set[UUID] | frozenset[UUID]) -> set[Pair]:
    return set(combinations(sorted(ids), 2))


def _build_analysis(record: _Record, scope: ScopeKey, key: UUID) -> AnalysisResult:
    input_id = uuid5(key, "input")
    entity_id = uuid5(key, "focus")
    entity_type = record.get("type", "information_system")
    mentions = []
    text = ""
    for number, name in enumerate(record["names"]):
        start = len(text)
        text += name
        mentions.append(
            EntityMention(
                mention_id=uuid5(key, f"mention-{number}"),
                entity_type=entity_type,
                source_span=SourceSpan(input_id=input_id, start=start, end=len(text)),
            )
        )
        text += " / "
    identifiers = tuple(
        Identifier(issuer=issuer, namespace=namespace, value=value)
        for issuer, namespace, value, _ in record.get("ids", ())
    )
    entities = [
        Entity(
            entity_id=entity_id,
            entity_type=entity_type,
            mention_ids=tuple(mention.mention_id for mention in mentions),
            identifiers=identifiers,
        )
    ]
    statements = []
    if "context" in record:
        neighbor, polarity = record["context"]
        relation_start = len(text)
        text += (
            f"{record['names'][0]} uses "
            if polarity == "positive"
            else (f"{record['names'][0]} does not use ")
        )
        neighbor_start = len(text)
        text += neighbor
        neighbor_id = uuid5(key, "related-entity")
        neighbor_mention = EntityMention(
            mention_id=uuid5(key, "related-mention"),
            entity_type="network",
            source_span=SourceSpan(input_id=input_id, start=neighbor_start, end=len(text)),
        )
        mentions.append(neighbor_mention)
        entities.append(
            Entity(
                entity_id=neighbor_id,
                entity_type="network",
                mention_ids=(neighbor_mention.mention_id,),
            )
        )
        statements.append(
            Statement(
                statement_id=uuid5(key, "relation"),
                subject=EntityReference(entity_id=entity_id),
                predicate="uses",
                object=EntityReference(entity_id=neighbor_id),
                polarity=StatementPolarity(polarity),
                certainty=StatementCertainty.CERTAIN,
                is_hypothetical=False,
                origin=StatementOrigin.EXTRACTED,
                source_spans=(SourceSpan(input_id=input_id, start=relation_start, end=len(text)),),
            )
        )
    if identifiers:
        text += " / " + " / ".join(identifier.value for identifier in identifiers)
    return AnalysisResult(
        input=InputData(
            input_id=input_id,
            context=InputContext(
                request_id=uuid5(key, "request"),
                direction=InputDirection.INPUT,
                organization_id=scope.organization_id,
                principal_id=scope.principal_id,
                session_id=scope.session_id,
                destination_id="synthetic-route",
            ),
            text=text,
        ),
        metadata=AnalysisMetadata(analysis_id=uuid5(key, "analysis"), analyzer="synthetic"),
        status=AnalysisStatus.SUCCESS,
        mentions=tuple(mentions),
        entities=tuple(entities),
        statements=tuple(statements),
    )


def _build_scenario(case: _Case) -> _Scenario:
    store = InMemoryEvidenceStore(initial_history_known_empty=True)
    case_key = uuid5(NAMESPACE_URL, f"n2sf-phase64:{case['id']}")
    assertions: dict[ScopeKey, list[VerifiedIdentifier]] = defaultdict(list)
    namespaces: dict[ScopeKey, set[IdentifierNamespace]] = defaultdict(set)
    labelled: dict[tuple[ScopeKey, str], set[UUID]] = defaultdict(set)
    for index, record in enumerate(case["records"]):
        key = uuid5(case_key, f"record-{index}")
        scope = SCOPE
        if "scope_variant" in record:
            scope = SCOPE.model_copy(update={record["scope_variant"]: "synthetic-other"})
        analysis = _build_analysis(record, scope, key)
        operation_id = uuid5(key, "operation")
        store.stage(
            PendingExposure(
                event_id=uuid5(key, "pending"),
                operation_id=operation_id,
                scope=scope,
                observed_at=NOW + timedelta(seconds=2 * index),
                input=analysis.input,
                analysis=analysis,
            )
        )
        token = store.snapshot(scope).token
        assert token is not None
        reservation = store.reserve(scope, operation_id, token)
        store.record(
            ExposureEvent(
                event_id=uuid5(key, "confirmed"),
                operation_id=operation_id,
                scope=scope,
                observed_at=NOW + timedelta(seconds=2 * index + 1),
                state=ExposureState.SENT_CONFIRMED,
                actual_scope=scope,
                actual_input=analysis.input,
                actual_analysis=analysis,
            ),
            reservation,
        )
        focus_id = analysis.entities[0].entity_id
        labelled[(scope, record["identity"])].add(focus_id)
        for id_index, (issuer, namespace, value, verified) in enumerate(record.get("ids", ())):
            if verified:
                assert issuer is not None
                namespaces[scope].add(IdentifierNamespace(issuer=issuer, namespace=namespace))
                assertions[scope].append(
                    VerifiedIdentifier(
                        assertion_id=uuid5(key, f"assertion-{id_index}"),
                        entity=CrossInputEntityReference(
                            scope=scope,
                            operation_id=operation_id,
                            input_id=analysis.input.input_id,
                            analysis_id=analysis.metadata.analysis_id,
                            entity_id=focus_id,
                            kind=EntityEvidenceKind.CONFIRMED,
                        ),
                        issuer=issuer,
                        namespace=namespace,
                        value=value,
                    )
                )
    authorities = {
        scope: IdentityAuthoritySnapshot(
            scope=scope,
            revision=uuid5(case_key, "authority"),
            namespaces=tuple(
                sorted(namespaces[scope], key=lambda item: (item.issuer, item.namespace))
            ),
            assertions=tuple(assertions[scope]),
        )
        for scope in dict.fromkeys(scope for scope, _ in labelled)
    }
    focus = frozenset(entity for entities in labelled.values() for entity in entities)
    truth = frozenset(pair for entities in labelled.values() for pair in _pairs(entities))
    return _Scenario(case["id"], store, authorities, focus, truth)


def _name_baseline(scenario: _Scenario) -> set[Pair]:
    predicted = set()
    for scope in scenario.authorities:
        postings: dict[str, set[UUID]] = defaultdict(set)
        for record in scenario.store.snapshot(scope).confirmed:
            analysis = record.analysis
            assert analysis is not None
            surfaces = {
                mention.mention_id: analysis.input.text[
                    mention.source_span.start : mention.source_span.end
                ]
                for mention in analysis.mentions
            }
            for entity in analysis.entities:
                for mention_id in entity.mention_ids:
                    name = " ".join(normalize("NFKC", surfaces[mention_id]).casefold().split())
                    if name:
                        postings[name].add(entity.entity_id)

        neighbors: dict[UUID, set[UUID]] = defaultdict(set)
        for posting in postings.values():
            first = min(posting)
            neighbors[first].update(posting)
            for entity_id in posting:
                neighbors[entity_id].add(first)
        seen = set()
        for seed in neighbors:
            if seed in seen:
                continue
            component = {seed}
            pending = [seed]
            while pending:
                for neighbor in neighbors[pending.pop()] - component:
                    component.add(neighbor)
                    pending.append(neighbor)
            seen.update(component)
            predicted.update(_pairs(component & scenario.focus))
    return predicted


def _resolve(scenario: _Scenario) -> set[Pair]:
    resolver = EntityResolver(scenario.store)
    predicted = set()
    for scope, authority in scenario.authorities.items():
        history = resolver.resolve(scope, authority=authority).history
        for entity in history.canonical_entities:
            predicted.update(
                _pairs({member.entity_id for member in entity.members} & scenario.focus)
            )
    return predicted


def _score(scenario: _Scenario, predicted: set[Pair]) -> _Counts:
    return _Counts(
        tp=len(scenario.truth & predicted),
        fp=len(predicted - scenario.truth),
        fn=len(scenario.truth - predicted),
        tn=len(_pairs(scenario.focus) - (scenario.truth | predicted)),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=21, help="timed passes over all scenarios")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    cases: list[_Case] = json.loads(CASES.read_text(encoding="utf-8"))
    scenarios = [_build_scenario(case) for case in cases]
    algorithms = {"name_baseline": _name_baseline, "proposed": _resolve}
    reference = {
        name: [algorithm(scenario) for scenario in scenarios]
        for name, algorithm in algorithms.items()
    }
    timings: dict[str, list[float]] = defaultdict(list)
    names = list(algorithms)
    for index in range(args.repeats):
        for name in names[:: (-1 if index % 2 else 1)]:
            start = perf_counter_ns()
            predictions = [algorithms[name](scenario) for scenario in scenarios]
            timings[name].append((perf_counter_ns() - start) / 1_000_000)
            if predictions != reference[name]:
                raise RuntimeError(f"{name} produced inconsistent pair decisions")

    report: dict[str, object] = {
        "python": platform.python_version(),
        "scenarios": len(scenarios),
        "focus_entities": sum(len(scenario.focus) for scenario in scenarios),
        "timed_repeats": args.repeats,
    }
    for name, predictions in reference.items():
        scores = list(zip(scenarios, predictions, strict=True))
        details = {scenario.name: _score(scenario, predicted) for scenario, predicted in scores}
        total = sum(details.values(), _Counts())
        report[name] = {
            **asdict(total),
            **total.metrics(),
            "median_ms_per_pass": median(timings[name]),
            "median_ms_per_scenario": median(timings[name]) / len(scenarios),
            "per_scenario": {case: asdict(counts) for case, counts in details.items()},
        }
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
