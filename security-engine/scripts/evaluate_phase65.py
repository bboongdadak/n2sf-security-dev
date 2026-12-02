"""Compare indexed candidate retrieval with an independent exhaustive scan."""

import argparse
import gc
import json
import platform
import tracemalloc
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from statistics import median
from time import perf_counter_ns
from uuid import NAMESPACE_URL, UUID, uuid5

from security_engine.core.models import (
    AnalysisIssueCode,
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
    IdentifierNamespace,
    IdentityAuthoritySnapshot,
    IdentityLinkStatus,
    InputContext,
    InputData,
    InputDirection,
    LiteralDatatype,
    LiteralValue,
    PendingExposure,
    ScopeKey,
    SourceSpan,
    Statement,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
    VerifiedIdentifier,
)
from security_engine.engines.aggregation import (
    CandidateRetrievalResult,
    EntityResolver,
    GraphLimits,
    GraphView,
    KnowledgeGraphRetriever,
    KnowledgeGraphSnapshot,
)
from security_engine.storage import InMemoryEvidenceStore

CASES = Path(__file__).with_name("phase65_evaluation_cases.json")
NOW = datetime(2026, 1, 1, tzinfo=UTC)
SCOPE = ScopeKey(
    organization_id="synthetic-organization",
    principal_id="synthetic-principal",
    session_id="synthetic-session",
    recipient_scope_id="synthetic-recipient",
)
OTHER_SCOPE = SCOPE.model_copy(update={"recipient_scope_id": "synthetic-other-recipient"})
NAMESPACE = IdentifierNamespace(issuer="synthetic-registry", namespace="asset")
type Label = tuple[str, tuple[str, ...]]


@dataclass(frozen=True)
class Scenario:
    name: str
    store: InMemoryEvidenceStore
    current: PendingExposure
    authority: IdentityAuthoritySnapshot
    claim_labels: dict[UUID, str]
    texts: dict[UUID, str]
    expected: frozenset[Label]
    expected_gap: str | None


def _render(
    record: dict, scenario_id: UUID
) -> tuple[PendingExposure, list[VerifiedIdentifier], dict[UUID, str]]:
    record_id = uuid5(scenario_id, record["id"])
    scope = OTHER_SCOPE if record.get("outside") else SCOPE
    input_id = uuid5(record_id, "input")
    operation_id = uuid5(record_id, "operation")
    analysis_id = uuid5(record_id, "analysis")
    labels, entities, mentions, statements, assertions = {}, [], [], [], []
    names, entity_ids = {}, {}
    text = record.get("prefix", "")
    if text:
        text += "\n"
    for local, descriptor in record["entities"].items():
        names[local], *anchor = descriptor
        entity_id = uuid5(record_id, f"entity:{local}")
        entity_ids[local] = entity_id
        mention_ids = []
        for name in names[local].split("|"):
            mention_id = uuid5(record_id, f"mention:{len(mentions)}")
            mention_ids.append(mention_id)
            mentions.append(
                EntityMention(
                    mention_id=mention_id,
                    entity_type="asset",
                    source_span=SourceSpan(
                        input_id=input_id, start=len(text), end=len(text) + len(name)
                    ),
                )
            )
            text += name + "\n"
        entities.append(
            Entity(entity_id=entity_id, entity_type="asset", mention_ids=tuple(mention_ids))
        )
        if anchor:
            assertions.append(
                VerifiedIdentifier(
                    assertion_id=uuid5(record_id, f"assertion:{local}"),
                    entity=CrossInputEntityReference(
                        scope=scope,
                        operation_id=operation_id,
                        input_id=input_id,
                        analysis_id=analysis_id,
                        entity_id=entity_id,
                        kind=(
                            EntityEvidenceKind.PENDING
                            if record["id"] == "c"
                            else EntityEvidenceKind.CONFIRMED
                        ),
                    ),
                    **NAMESPACE.model_dump(),
                    value=anchor[0],
                )
            )
    for label, subject, predicate, obj, *modality in record["claims"]:
        mode = modality[0] if modality else "positive"
        if isinstance(obj, dict):
            datatype, value = next(iter(obj.items()))
            literal_or_entity = LiteralValue(datatype=LiteralDatatype(datatype), value=value)
            display_object = json.dumps(value, ensure_ascii=False)
        else:
            literal_or_entity = EntityReference(entity_id=entity_ids[obj])
            display_object = names[obj].split("|")[0]
        clause = f"{names[subject].split('|')[0]} {mode} {predicate} {display_object}."
        span = SourceSpan(input_id=input_id, start=len(text), end=len(text) + len(clause))
        statement_id = uuid5(record_id, f"statement:{label}")
        labels[statement_id] = label
        statements.append(
            Statement(
                statement_id=statement_id,
                subject=EntityReference(entity_id=entity_ids[subject]),
                predicate=predicate,
                object=literal_or_entity,
                polarity=StatementPolarity.NEGATIVE
                if mode == "negative"
                else StatementPolarity.POSITIVE,
                certainty=StatementCertainty.UNCERTAIN
                if mode == "uncertain"
                else StatementCertainty.CERTAIN,
                is_hypothetical=mode == "hypothetical",
                origin=StatementOrigin.EXTRACTED,
                source_spans=(span,),
            )
        )
        text += clause + "\n"

    source = InputData(
        input_id=input_id,
        context=InputContext(
            request_id=uuid5(record_id, "request"),
            direction=InputDirection.INPUT,
            organization_id=scope.organization_id,
            principal_id=scope.principal_id,
            session_id=scope.session_id,
            destination_id="synthetic-oracle-route",
        ),
        text=text,
    )
    state = record.get("status", "success")
    analysis = None
    if state != "missing":
        analysis = AnalysisResult(
            input=source,
            metadata=AnalysisMetadata(analysis_id=analysis_id, analyzer="synthetic-oracle"),
            status=AnalysisStatus(state),
            issues=(AnalysisIssueCode.INCOMPLETE,) if state == "partial" else (),
            entities=tuple(entities),
            mentions=tuple(mentions),
            statements=tuple(statements),
        )
    return (
        PendingExposure(
            event_id=uuid5(record_id, "stage"),
            operation_id=operation_id,
            scope=scope,
            observed_at=NOW,
            input=source,
            analysis=analysis,
        ),
        assertions if analysis is not None else [],
        labels,
    )


def _prepare(case: dict) -> Scenario:
    store = InMemoryEvidenceStore(initial_history_known_empty=True)
    case_id = uuid5(NAMESPACE_URL, f"n2sf-phase65:{case['id']}")
    history = {record["id"]: record for record in case["history"]}
    current = case["current"]
    if "copy" in current:
        current = {**history[current["copy"]], "id": current["id"]}
    labels = {}
    texts = {}
    assertions = []
    records = [*history.values(), *(_noise(index) for index in range(case.get("noise_records", 0)))]
    for record in [*records, current]:
        payload, record_assertions, record_labels = _render(record, case_id)
        store.stage(payload)
        labels.update(record_labels)
        texts[payload.input.input_id] = payload.input.text
        if payload.scope == SCOPE:
            assertions.extend(record_assertions)
        if record is current:
            pending = payload
            continue
        _confirm(store, payload)
    return Scenario(
        case["id"],
        store,
        pending,
        IdentityAuthoritySnapshot(
            scope=SCOPE,
            revision=uuid5(case_id, "authority"),
            namespaces=(NAMESPACE,),
            assertions=tuple(assertions),
        ),
        labels,
        texts,
        frozenset((mode, tuple(sorted(claims))) for mode, *claims in case["expected"]),
        case.get("gap"),
    )


def _confirm(store: InMemoryEvidenceStore, payload: PendingExposure) -> None:
    token = store.snapshot(payload.scope).token
    assert token is not None
    reservation = store.reserve(payload.scope, payload.operation_id, token)
    store.record(
        ExposureEvent(
            event_id=uuid5(payload.event_id, "sent"),
            operation_id=payload.operation_id,
            scope=payload.scope,
            observed_at=NOW,
            state=ExposureState.SENT_CONFIRMED,
            actual_scope=payload.scope,
            actual_input=payload.input,
            actual_analysis=payload.analysis,
        ),
        reservation,
    )


def _noise(index: int) -> dict:
    # Enough disconnected history to reveal a global scan without using real data.
    return {
        "id": f"noise-{index}",
        "entities": {str(j): [f"합성 독립 노드 {index}/{j}"] for j in range(6)},
        "claims": [[f"noise-{index}-{j}", str(j), "uses", str(j + 1)] for j in range(5)],
    }


def _measure[T](run: Callable[[], T]) -> tuple[T, int]:
    start = perf_counter_ns()
    result = run()
    return result, perf_counter_ns() - start


def _peak_bytes(run: Callable[[], object]) -> int:
    gc.collect()
    tracemalloc.start()
    try:
        run()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def _metrics(observations: list[tuple[frozenset[Label], frozenset[Label]]]) -> dict:
    tp = sum(len(actual & expected) for actual, expected in observations)
    fp = sum(len(actual - expected) for actual, expected in observations)
    fn = sum(len(expected - actual) for actual, expected in observations)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None,
    }


type Node = tuple[UUID, UUID, UUID]
type Endpoint = tuple[UUID, Node]


def _node(reference: CrossInputEntityReference) -> Node:
    return reference.input_id, reference.analysis_id, reference.entity_id


@dataclass(frozen=True)
class _Premise:
    label: str
    operation_id: UUID
    input_id: UUID
    current: bool
    start: Endpoint
    end: Endpoint | None
    literal_key: tuple | None
    shape: tuple
    citation: tuple


@dataclass(frozen=True)
class _Walk:
    premise: _Premise
    start: Endpoint | None
    end: Endpoint | None


def _oracle_premises(graph: GraphView, scenario: Scenario) -> list[_Premise]:
    def excerpts(input_id: UUID, spans: tuple[SourceSpan, ...]) -> tuple[str, ...]:
        text = scenario.texts[input_id]
        return tuple(sorted({text[span.start : span.end] for span in spans}))

    shapes = {
        _node(item.reference): (
            item.entity.entity_type,
            excerpts(
                item.reference.input_id, tuple(mention.source_span for mention in item.mentions)
            ),
        )
        for item in graph.entities
    }
    premises = []
    for claim in graph.claims:
        fact = claim.statement
        if (
            fact.origin is not StatementOrigin.EXTRACTED
            or fact.polarity is not StatementPolarity.POSITIVE
            or fact.certainty is not StatementCertainty.CERTAIN
            or fact.is_hypothetical
        ):
            continue
        end = None
        literal_key = None
        if isinstance(fact.object, LiteralValue):
            literal_key = (fact.predicate, fact.object.datatype, fact.object.value)
            object_shape = ("literal", fact.object.datatype, fact.object.value)
        else:
            end = claim.object_canonical_id, _node(claim.object_entity)
            object_shape = ("entity", shapes[end[1]])
        subject = _node(claim.subject)
        citation = (
            shapes[subject],
            fact.predicate,
            object_shape,
            excerpts(claim.source.input_id, fact.source_spans),
        )
        premises.append(
            _Premise(
                scenario.claim_labels[fact.statement_id],
                claim.source.operation_id,
                claim.source.input_id,
                claim.source.kind is EntityEvidenceKind.PENDING,
                (claim.subject_canonical_id, subject),
                end,
                literal_key,
                (claim.subject_canonical_id, fact.predicate, end[0] if end else literal_key),
                citation,
            )
        )
    return premises


def _oracle(
    snapshot: KnowledgeGraphSnapshot,
    scenario: Scenario,
    rejected_identities: frozenset[tuple[Node, Node]],
) -> tuple[frozenset[Label], int]:
    """Enumerate paths from every oriented premise with full scans at each extension."""
    graph = snapshot.combined
    assert graph is not None
    premises = _oracle_premises(graph, scenario)
    known_matches = set()
    uncertain_pairs = []
    node_groups = {_node(item.reference): item.canonical_id for item in graph.entities}
    excluded_groups = {
        frozenset((node_groups[left], node_groups[right])) for left, right in rejected_identities
    }
    for link in graph.links:
        left, right = _node(link.left), _node(link.right)
        if link.status is IdentityLinkStatus.MATCH:
            known_matches.add(frozenset((left, right)))
        elif link.status is IdentityLinkStatus.UNRESOLVED:
            uncertain_pairs.extend(((left, right), (right, left)))

    def directly_same(a: Node, b: Node) -> bool:
        return a == b or frozenset((a, b)) in known_matches

    def bridge(a: Endpoint, b: Endpoint) -> str | None:
        if a[0] == b[0]:
            return "confirmed" if directly_same(a[1], b[1]) else None
        if frozenset((a[0], b[0])) in excluded_groups:
            return None
        for left, right in uncertain_pairs:
            if (
                node_groups[left] == a[0]
                and node_groups[right] == b[0]
                and directly_same(a[1], left)
                and directly_same(b[1], right)
            ):
                return "potential"
        return None

    def different_entities(a: Node, b: Node) -> bool:
        if a[:2] == b[:2]:
            return a[-1] != b[-1]
        return (a, b) in rejected_identities or (b, a) in rejected_identities

    def duplicate_quote(a: _Premise, b: _Premise) -> bool:
        if a.citation != b.citation or different_entities(a.start[1], b.start[1]):
            return False
        return a.end is None or b.end is None or not different_entities(a.end[1], b.end[1])

    historic = [premise for premise in premises if not premise.current]
    staged = [premise for premise in premises if premise.current]
    noncurrent_texts = {
        scenario.texts[item.input_id]
        for item in graph.sources
        if item.kind is EntityEvidenceKind.CONFIRMED
    }
    current_text_repeated = scenario.current.input.text in noncurrent_texts
    shapes = {premise.shape for premise in historic}
    citations: dict[tuple, list[_Premise]] = defaultdict(list)
    for premise in historic:
        citations[premise.citation].append(premise)
    new_premises = {
        premise.label
        for premise in staged
        if not current_text_repeated
        and premise.shape not in shapes
        and not any(duplicate_quote(premise, old) for old in citations.get(premise.citation, ()))
    }
    walks = [
        _Walk(premise, start, end)
        for premise in premises
        for start, end in ((premise.start, premise.end), (premise.end, premise.start))
        if start is None or end is None or start[0] != end[0]
    ]
    found: set[Label] = set()
    inspections = 0

    def emit(mode: str, *proof: _Premise) -> None:
        found.add((mode, tuple(sorted(item.label for item in proof))))

    def distinct(a: _Premise, b: _Premise) -> bool:
        if duplicate_quote(a, b):
            return False
        if a.operation_id == b.operation_id:
            return True
        return a.input_id != b.input_id and scenario.texts[a.input_id] != scenario.texts[b.input_id]

    def walk(path: tuple[_Walk, ...], seen: frozenset[UUID], mode: str, depth: int) -> None:
        nonlocal inspections
        last = path[-1]
        if len(path) >= 2 and any(step.premise.label in new_premises for step in path):
            if any(not step.premise.current for step in path):
                emit(mode, *(step.premise for step in path))
        if len(path) == 3 or last.end is None:
            return
        for step in walks:
            inspections += 1
            if step.start is None or step.premise in (prior.premise for prior in path):
                continue
            if step.start[0] != last.end[0] and step.start[0] in seen:
                continue
            if step.end is not None and (step.end[0] in seen or depth == 2):
                continue
            if any(not distinct(step.premise, prior.premise) for prior in path):
                continue
            connection = bridge(last.end, step.start)
            if connection is None or (connection == mode == "potential"):
                continue
            new_nodes = (step.start[0],) if step.end is None else (step.start[0], step.end[0])
            walk(
                (*path, step),
                seen.union(new_nodes),
                "potential" if "potential" in (mode, connection) else "confirmed",
                depth + (step.end is not None),
            )

    for step in walks:
        inspections += 1
        walk(
            (step,),
            frozenset(endpoint[0] for endpoint in (step.start, step.end) if endpoint),
            "confirmed",
            int(step.premise.end is not None),
        )

    for current in staged:
        if current.label not in new_premises or current.literal_key is None:
            continue
        for old in historic:
            inspections += 1
            if (
                old.literal_key == current.literal_key
                and old.start[0] != current.start[0]
                and distinct(old, current)
            ):
                emit("confirmed", old, current)

    if not current_text_repeated:
        current_with_claims = {
            endpoint[1]
            for premise in staged
            for endpoint in (premise.start, premise.end)
            if endpoint
        }
        for link in graph.links:
            if link.left.kind == link.right.kind:
                continue
            a, b = link.left, link.right
            if link.status is IdentityLinkStatus.UNRESOLVED and (
                frozenset((node_groups[_node(a)], node_groups[_node(b)])) in excluded_groups
            ):
                continue
            current_ref, old_ref = (a, b) if a.kind is EntityEvidenceKind.PENDING else (b, a)
            if _node(current_ref) in current_with_claims:
                continue
            for old in historic:
                inspections += 1
                if any(
                    endpoint and endpoint[1] == _node(old_ref) for endpoint in (old.start, old.end)
                ):
                    emit(
                        "confirmed" if link.status is IdentityLinkStatus.MATCH else "potential", old
                    )
    return frozenset(found), inspections


def _indexed_labels(result: CandidateRetrievalResult, scenario: Scenario) -> frozenset[Label]:
    return frozenset(
        (
            mode,
            tuple(
                sorted(scenario.claim_labels[claim.statement.statement_id] for claim in item.claims)
            ),
        )
        for mode, candidates in (("confirmed", result.confirmed), ("potential", result.potential))
        for item in candidates
    )


def _evaluate(scenarios: list[Scenario], repeats: int) -> dict:
    observations = {"indexed": [], "exhaustive": []}
    rows = []
    for scenario in scenarios:
        retriever = KnowledgeGraphRetriever(scenario.store)
        kwargs = {"authority": scenario.authority, "current": scenario.current}

        def build(retriever=retriever, kwargs=kwargs):
            return retriever.build(SCOPE, **kwargs)

        snapshot = build()
        identity = EntityResolver(scenario.store).resolve(
            SCOPE, authority=scenario.authority, current=scenario.current
        )
        assert identity.token == snapshot.token
        assert identity.preview is not None
        rejected_identities = frozenset(
            (_node(link.left), _node(link.right))
            for link in identity.preview.links
            if link.status is IdentityLinkStatus.NO_MATCH
        )

        def indexed(retriever=retriever, snapshot=snapshot, kwargs=kwargs):
            return retriever.retrieve(snapshot, **kwargs)

        def exhaustive(
            snapshot=snapshot, scenario=scenario, rejected_identities=rejected_identities
        ):
            return _oracle(snapshot, scenario, rejected_identities)

        result = indexed()
        indexed_labels = _indexed_labels(result, scenario)
        oracle_labels, inspections = exhaustive()
        observations["indexed"].append((indexed_labels, scenario.expected))
        observations["exhaustive"].append((oracle_labels, scenario.expected))
        times: dict[str, list[int]] = {"build": [], "indexed": [], "exhaustive": []}
        for repeat in range(repeats):
            methods = [("indexed", indexed), ("exhaustive", exhaustive)]
            if repeat % 2:
                methods.reverse()
            for label, run in [("build", build), *methods]:
                _, elapsed = _measure(run)
                times[label].append(elapsed)
        coverage_gaps = {item.value for item in result.coverage_issues}
        rows.append(
            {
                "id": scenario.name,
                "expected": sorted(scenario.expected),
                "indexed": sorted(indexed_labels),
                "exhaustive": sorted(oracle_labels),
                "candidate_count": len(result.confirmed) + len(result.potential),
                "distinct_claim_combinations": len(indexed_labels),
                "candidate_kinds": sorted(
                    item.kind.value for item in (*result.confirmed, *result.potential)
                ),
                "coverage": result.coverage.value,
                "coverage_gaps": sorted(coverage_gaps),
                "identity_issues": [item.value for item in result.identity_issues],
                "retrieval_issues": [item.value for item in result.issues],
                "expected_gap_present": (
                    scenario.expected_gap is None or scenario.expected_gap in coverage_gaps
                ),
                "equivalent_labels": indexed_labels == oracle_labels,
                "claim_count": len(snapshot.combined.claims),
                "indexed_work_items": result.work_items,
                "exhaustive_inspections": inspections,
                "median_ms": {label: median(values) / 1_000_000 for label, values in times.items()},
                "peak_bytes": {
                    "build": _peak_bytes(build),
                    "indexed": _peak_bytes(indexed),
                    "exhaustive": _peak_bytes(exhaustive),
                },
            }
        )
    return {
        "python": platform.python_version(),
        "repeats": repeats,
        "metrics": {label: _metrics(values) for label, values in observations.items()},
        "cases": rows,
    }


def _invalidation(scenario: Scenario) -> dict:
    retriever = KnowledgeGraphRetriever(scenario.store)
    current = scenario.current
    original = retriever.evaluate(SCOPE, current=current, authority=scenario.authority)
    withdrawn_authority = scenario.authority.model_copy(
        update={"revision": uuid5(scenario.authority.revision, "revoked"), "assertions": ()}
    )
    rejected = retriever.retrieve(original.snapshot, current=current, authority=withdrawn_authority)
    refreshed = retriever.revalidate(
        original.snapshot, current=current, authority=withdrawn_authority
    )
    after_withdrawal = retriever.retrieve(
        refreshed.snapshot, current=current, authority=withdrawn_authority
    )
    extra, _, _ = _render(_noise(1000), scenario.authority.revision)
    scenario.store.stage(extra)
    _confirm(scenario.store, extra)
    after_history_change = retriever.retrieve(
        refreshed.snapshot, current=current, authority=withdrawn_authority
    )
    return {
        "initial_confirmed": len(original.confirmed),
        "authority_change": {
            "coverage": rejected.coverage.value,
            "issues": [item.value for item in rejected.issues],
            "confirmed": len(rejected.confirmed),
            "potential": len(rejected.potential),
        },
        "withdrawn_links": len(refreshed.withdrawn_preview),
        "refreshed_confirmed": len(after_withdrawal.confirmed),
        "history_change": {
            "coverage": after_history_change.coverage.value,
            "issues": [item.value for item in after_history_change.issues],
            "confirmed": len(after_history_change.confirmed),
            "potential": len(after_history_change.potential),
        },
    }


def _limits(scenario: Scenario) -> dict:
    checks = {}
    for label, limits in (
        ("candidate", GraphLimits(max_candidates=1)),
        ("work", GraphLimits(max_work_items=1)),
        ("depth", GraphLimits(max_depth=0)),
    ):
        result = KnowledgeGraphRetriever(scenario.store, limits=limits).evaluate(
            SCOPE, authority=scenario.authority, current=scenario.current
        )
        checks[label] = {
            "coverage": result.coverage.value,
            "issues": [item.value for item in result.issues],
            "work_items": result.work_items,
            **_metrics([(_indexed_labels(result, scenario), scenario.expected)]),
        }
    return checks


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", default=5, type=int)
    parser.add_argument("--case", action="append", default=[], help="Run only selected case IDs")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    cases = json.loads(CASES.read_text(encoding="utf-8"))
    selected = [case for case in cases if not args.case or case["id"] in args.case]
    if not selected or set(args.case) - {case["id"] for case in selected}:
        parser.error("unknown or empty case selection")
    scenarios = [_prepare(case) for case in selected]
    report = _evaluate(scenarios, args.repeats)
    for scenario in scenarios:
        if scenario.name == "verified_alias":
            report["invalidation_checks"] = _invalidation(scenario)
        if scenario.name == "both_ends_of_current_relation":
            report["limit_checks"] = _limits(scenario)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
