"""Run the held-out Phase 6.6.1 synthetic comparison against a path heuristic."""

import argparse
import gc
import json
import platform
import tracemalloc
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from pathlib import Path
from statistics import median
from time import perf_counter_ns
from uuid import NAMESPACE_URL, UUID, uuid5

from evaluate_phase65 import NAMESPACE, NOW, OTHER_SCOPE, SCOPE, _confirm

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
    IdentityAuthoritySnapshot,
    IdentityLink,
    IdentityLinkStatus,
    InputContext,
    InputData,
    InputDirection,
    LiteralDatatype,
    LiteralValue,
    PendingExposure,
    SourceSpan,
    Statement,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
    VerifiedIdentifier,
)
from security_engine.engines.aggregation import (
    ClaimValidity,
    GraphClaim,
    GraphLimits,
    GraphView,
    InferenceLimits,
    InferenceResult,
    InferenceRule,
    KnowledgeGraphRetriever,
    KnowledgeGraphSnapshot,
    RuleAtom,
    RuleInferenceEngine,
    RuleRegistry,
    RuleVariable,
)
from security_engine.engines.aggregation._identity_candidates import normalize_identity_name
from security_engine.storage import InMemoryEvidenceStore

CASES = Path(__file__).with_name("phase661_evaluation_cases.json")


@dataclass(frozen=True)
class Fixture:
    store: InMemoryEvidenceStore
    authority: IdentityAuthoritySnapshot
    current: PendingExposure
    entity_names: dict[UUID, str]
    statement_names: dict[UUID, str]
    statements: dict[UUID, Statement]
    texts: dict[UUID, str]
    operations: dict[UUID, PendingExposure]


def _prepare(case: dict) -> Fixture:
    store = InMemoryEvidenceStore(initial_history_known_empty=True)
    case_id = uuid5(NAMESPACE_URL, f"n2sf-phase661-eval:{case['id']}")
    assertions = []
    entity_names, statement_names, statements, texts, operations = {}, {}, {}, {}, {}
    history = case["history"]
    current = case["current"]
    if "copy" in current:
        previous = next(record for record in history if record["id"] == current["copy"])
        current = {**previous, "id": current["id"]}
    for record in [*history, current]:
        record_id = uuid5(case_id, record["id"])
        input_id = uuid5(record_id, "input")
        operation_id = uuid5(record_id, "operation")
        analysis_id = uuid5(record_id, "analysis")
        scope = OTHER_SCOPE if record.get("outside") else SCOPE
        kind = EntityEvidenceKind.PENDING if record is current else EntityEvidenceKind.CONFIRMED
        text = ""
        entities, mentions, claims = [], [], []
        local = {}
        for label, (name, entity_type, *anchor) in record["entities"].items():
            entity_id = uuid5(record_id, f"entity:{label}")
            local[label] = entity_id
            entity_names[entity_id] = name
            mention_id = uuid5(record_id, f"mention:{label}")
            mentions.append(
                EntityMention(
                    mention_id=mention_id,
                    entity_type=entity_type,
                    source_span=SourceSpan(
                        input_id=input_id, start=len(text), end=len(text) + len(name)
                    ),
                )
            )
            text += name + "\n"
            entities.append(
                Entity(entity_id=entity_id, entity_type=entity_type, mention_ids=(mention_id,))
            )
            if anchor and scope == SCOPE:
                assertions.append(
                    VerifiedIdentifier(
                        assertion_id=uuid5(record_id, f"assert:{label}"),
                        entity=CrossInputEntityReference(
                            scope=scope,
                            operation_id=operation_id,
                            input_id=input_id,
                            analysis_id=analysis_id,
                            entity_id=entity_id,
                            kind=kind,
                        ),
                        issuer=NAMESPACE.issuer,
                        namespace=NAMESPACE.namespace,
                        value=anchor[0],
                    )
                )
        for label, subject, predicate, obj, *options in record["claims"]:
            flags = options[0] if options else {}
            if isinstance(obj, dict):
                datatype, value = next(iter(obj.items()))
                object_term = LiteralValue(datatype=LiteralDatatype(datatype), value=value)
                display = json.dumps(value, ensure_ascii=False)
            else:
                object_term = EntityReference(entity_id=local[obj])
                display = entity_names[local[obj]]
            polarity = StatementPolarity(flags.get("polarity", "positive"))
            clause = f"{entity_names[local[subject]]} {predicate} {display} [{polarity.value}]"
            if "interval" in flags:
                clause += f" {' ~ '.join(flags['interval'])}"
            span = SourceSpan(input_id=input_id, start=len(text), end=len(text) + len(clause))
            text += clause + ".\n"
            statement_id = uuid5(record_id, f"statement:{label}")
            claim = Statement(
                statement_id=statement_id,
                subject=EntityReference(entity_id=local[subject]),
                predicate=predicate,
                object=object_term,
                polarity=polarity,
                certainty=StatementCertainty(flags.get("certainty", "certain")),
                is_hypothetical=flags.get("hypothetical", False),
                origin=StatementOrigin.EXTRACTED,
                source_spans=(span,),
            )
            claims.append(claim)
            statement_names[statement_id], statements[statement_id] = label, claim
        source = InputData(
            input_id=input_id,
            context=InputContext(
                request_id=uuid5(record_id, "request"),
                direction=InputDirection.INPUT,
                organization_id=scope.organization_id,
                principal_id=scope.principal_id,
                session_id=scope.session_id,
                destination_id="phase-661-synthetic-route",
            ),
            text=text,
        )
        status = AnalysisStatus(record.get("status", "success"))
        analysis = AnalysisResult(
            input=source,
            metadata=AnalysisMetadata(analysis_id=analysis_id, analyzer="phase-661-synthetic"),
            status=status,
            issues=(AnalysisIssueCode.INCOMPLETE,) if status is AnalysisStatus.PARTIAL else (),
            mentions=tuple(mentions),
            entities=tuple(entities),
            statements=tuple(claims),
        )
        pending = PendingExposure(
            event_id=uuid5(record_id, "stage"),
            operation_id=operation_id,
            scope=scope,
            input=source,
            analysis=analysis,
            observed_at=NOW,
        )
        texts[input_id], operations[operation_id] = text, pending
        store.stage(pending)
        if record is not current:
            _confirm(store, pending)
    return Fixture(
        store=store,
        authority=IdentityAuthoritySnapshot(
            scope=SCOPE,
            revision=uuid5(case_id, "authority"),
            namespaces=(NAMESPACE,),
            assertions=tuple(assertions),
        ),
        current=pending,
        entity_names=entity_names,
        statement_names=statement_names,
        statements=statements,
        texts=texts,
        operations=operations,
    )


def _timed[T](run: Callable[[], T], repeats: int) -> tuple[T, float, int]:
    samples = []
    for _ in range(repeats):
        start = perf_counter_ns()
        result = run()
        samples.append((perf_counter_ns() - start) / 1_000_000)
    gc.collect()
    tracemalloc.start()
    try:
        run()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    return result, median(samples), peak


type Key = tuple[str | tuple[str, str | int | float | bool], ...]


@dataclass(frozen=True)
class Witness:
    labels: frozenset[str]
    identities: int
    mention: bool
    valid_sources: bool


@dataclass(frozen=True)
class Prediction:
    key: Key
    mode: str
    novelty: str
    witnesses: tuple[Witness, ...]


def _key(parts: list) -> Key:
    return tuple(next(iter(part.items())) if isinstance(part, dict) else part for part in parts)


def _valid_claim(claim: GraphClaim, fixture: Fixture) -> bool:
    source, statement = claim.source, claim.statement
    record = fixture.operations.get(source.operation_id)
    return (
        record is not None
        and record.scope == source.scope == SCOPE
        and record.input.input_id == source.input_id
        and record.analysis is not None
        and record.analysis.metadata.analysis_id == source.analysis_id
        and statement == fixture.statements.get(statement.statement_id)
        and all(
            span.input_id == source.input_id
            and bool(fixture.texts[span.input_id][span.start : span.end])
            and span.end <= len(fixture.texts[span.input_id])
            for span in statement.source_spans
        )
    )


def _valid_link(link: IdentityLink, fixture: Fixture) -> bool:
    assertions = {item.assertion_id: item.entity for item in fixture.authority.assertions}
    if any(
        endpoint.scope != SCOPE or endpoint.input_id not in fixture.texts
        for endpoint in (link.left, link.right)
    ):
        return False
    return all(
        all(
            fixture.texts[item.source_span.input_id][item.source_span.start : item.source_span.end]
            == fixture.entity_names[item.entity.entity_id]
            for item in support.mentions
        )
        and all(assertions.get(item.assertion_id) == item.entity for item in support.assertions)
        and all(item.statement_id in fixture.statements for item in support.statements)
        for support in link.support
    )


def _witness(nodes: dict, root, fixture: Fixture, *, allow_direct: bool = False) -> Witness:
    seen, active, labels = set(), set(), set()
    identity_count = 0
    mention = False
    valid_sources = True

    def visit(node_id) -> None:
        nonlocal identity_count, mention, valid_sources
        if node_id in active or node_id not in nodes:
            valid_sources = False
            return
        if node_id in seen:
            return
        seen.add(node_id)
        active.add(node_id)
        node = nodes[node_id]
        if node.claim is not None:
            statement_id = node.claim.statement.statement_id
            valid_sources &= _valid_claim(node.claim, fixture)
            if statement_id in fixture.statement_names:
                labels.add(fixture.statement_names[statement_id])
        if node.identity_link is not None:
            valid_sources &= _valid_link(node.identity_link, fixture)
            identity_count += 1
        if node.mention is not None:
            mention = True
            span = node.mention.source_span
            valid_sources &= (
                fixture.texts[span.input_id][span.start : span.end]
                == fixture.entity_names[node.mention.entity.entity_id]
            )
        if node.validity is not None:
            validity = node.validity
            span = validity.source_span
            clip = fixture.texts[span.input_id][span.start : span.end]
            claim = fixture.statements.get(validity.statement_id)
            valid_sources &= (
                claim is not None
                and span in claim.source_spans
                and span.input_id == validity.source.input_id
                and f"{validity.valid_from.isoformat()} ~ {validity.valid_until.isoformat()}"
                in clip
            )
        for child in node.children:
            visit(child)
        active.remove(node_id)

    visit(root)
    valid_sources &= root in nodes and (
        bool(nodes[root].rule_id and nodes[root].rule_version)
        or (allow_direct and nodes[root].claim is not None)
    )
    return Witness(frozenset(labels), identity_count, mention, valid_sources)


def _predictions(result: InferenceResult, fixture: Fixture) -> list[Prediction]:
    nodes = {node.node_id: node for node in result.proof.nodes}
    novelty_values = {"new_combination": "new", "undetermined": "unknown"}
    predictions = []
    for mode, conclusions in (("confirmed", result.confirmed), ("potential", result.potential)):
        for conclusion in conclusions:
            names = []
            alias_slot = None
            for index, argument in enumerate(conclusion.arguments):
                if argument.alias is not None:
                    alias_slot = index
                    display = fixture.entity_names[argument.entity.entity_id]
                    names.append(
                        display
                        if normalize_identity_name(display) == argument.alias
                        else argument.alias
                    )
                elif argument.entity is not None:
                    names.append(fixture.entity_names[argument.entity.entity_id])
                else:
                    names.append((argument.literal.datatype.value, argument.literal.value))
            if alias_slot is not None:
                key = ("attribution", names[0], conclusion.predicate, *names[1:])
            else:
                key = (conclusion.predicate, *names)
            predictions.append(
                Prediction(
                    key,
                    mode,
                    novelty_values.get(conclusion.novelty.value, conclusion.novelty.value),
                    tuple(_witness(nodes, root, fixture) for root in conclusion.proof_roots),
                )
            )
    return predictions


_PATH_PREDICATES = {
    ("operates", "scheduled_for"): "operating_schedule",
    ("responsible_for", "evaluation"): "responsible_evaluation",
}


def _paths(
    view: GraphView, fixture: Fixture, rule: str | None
) -> dict[tuple[Key, str], list[Witness]]:
    starts = defaultdict(list)
    for claim in view.claims:
        if claim.eligible:
            starts[claim.subject_canonical_id].append(claim)
    links = {
        frozenset((link.left.local_key, link.right.local_key)): link
        for link in view.links
        if link.status in (IdentityLinkStatus.MATCH, IdentityLinkStatus.UNRESOLVED)
    }
    canonical = {entity.reference.local_key: entity.canonical_id for entity in view.entities}
    unresolved = defaultdict(set)
    for link in view.links:
        if link.status is IdentityLinkStatus.UNRESOLVED:
            left, right = canonical[link.left.local_key], canonical[link.right.local_key]
            unresolved[left].add(right)
            unresolved[right].add(left)
    results = defaultdict(list)
    for left in view.claims:
        if not left.eligible or left.object_entity is None:
            continue
        adjacent = {left.object_canonical_id} | unresolved[left.object_canonical_id]
        for middle in adjacent:
            for right in starts[middle]:
                if left is right:
                    continue
                relation = (left.statement.predicate, right.statement.predicate)
                relation_name = _PATH_PREDICATES.get(relation, relation[1])
                subject = fixture.entity_names[left.subject.entity_id]
                target = fixture.entity_names[left.object_entity.entity_id]
                obj = right.statement.object
                if isinstance(obj, LiteralValue):
                    value = (obj.datatype.value, obj.value)
                else:
                    value = fixture.entity_names[obj.entity_id]
                paired_link = links.get(
                    frozenset((left.object_entity.local_key, right.subject.local_key))
                )
                confirmed = middle == left.object_canonical_id
                if not confirmed and paired_link is None:
                    continue
                labels = frozenset(
                    (
                        fixture.statement_names[left.statement.statement_id],
                        fixture.statement_names[right.statement.statement_id],
                    )
                )
                mode = "confirmed" if confirmed else "potential"
                if rule == "servicing_window" and relation_name == "operating_schedule":
                    key = (rule, subject, value)
                else:
                    key = (relation_name, subject, target, value)
                results[(key, mode)].append(
                    Witness(
                        labels,
                        int(paired_link is not None),
                        False,
                        _valid_claim(left, fixture)
                        and _valid_claim(right, fixture)
                        and (paired_link is None or _valid_link(paired_link, fixture)),
                    )
                )
    return results


def _baseline(
    snapshot: KnowledgeGraphSnapshot, fixture: Fixture, rule: str | None
) -> list[Prediction]:
    if snapshot.current is None or snapshot.combined is None:
        return []
    history = _paths(snapshot.history, fixture, rule)
    current = _paths(snapshot.current, fixture, rule)
    findings = []
    for (key, mode), witnesses in _paths(snapshot.combined, fixture, rule).items():
        novelty = "unknown"
        if mode == "confirmed":
            in_history, in_current = (key, mode) in history, (key, mode) in current
            if in_history and in_current:
                novelty = "both"
            elif in_history:
                novelty = "history"
            elif in_current:
                novelty = "current"
            else:
                novelty = "new"
        findings.append(Prediction(key, mode, novelty, tuple(witnesses)))
    return findings


def _evidence_matches(prediction: Prediction, expected: dict) -> bool:
    alternatives = {frozenset(labels) for labels in expected["proofs"]}
    return (
        len(prediction.witnesses) >= expected.get("alternative_min", 1)
        and all(
            witness.valid_sources
            and witness.labels in alternatives
            and (expected["key"][0] != "attribution" or witness.mention)
            for witness in prediction.witnesses
        )
        and any(
            witness.identities >= expected.get("identity_min", 0)
            for witness in prediction.witnesses
        )
    )


def _metrics(cases: list[tuple[list[Prediction], dict]]) -> dict:
    tp = fp = fn = novelty_ok = evidence_ok = 0
    details = []
    for predictions, case in cases:
        expected = {(_key(row["key"]), row["mode"]): row for row in case["expected"]}
        actual = {(row.key, row.mode): row for row in predictions}
        confirmed = len(expected.keys() & actual.keys())
        tp += confirmed
        missing = set(expected) - set(actual)
        extra = set(actual) - set(expected)
        fn += len(missing)
        fp += len(extra) + len(predictions) - len(actual)
        novelty_wrong = []
        evidence_wrong = []
        for key in expected.keys() & actual.keys():
            if actual[key].novelty == expected[key]["novelty"]:
                novelty_ok += 1
            else:
                novelty_wrong.append((key, actual[key].novelty))
            if _evidence_matches(actual[key], expected[key]):
                evidence_ok += 1
            else:
                evidence_wrong.append(key)
        if missing or extra or novelty_wrong or evidence_wrong:
            details.append(
                {
                    "case": case["id"],
                    "missing": sorted(missing, key=repr),
                    "extra": sorted(extra, key=repr),
                    "novelty_wrong": novelty_wrong,
                    "evidence_wrong": evidence_wrong,
                }
            )
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fn + fp) if tp + fn + fp else None,
        "novelty_accuracy_on_matched": novelty_ok / tp if tp else None,
        "evidence_accuracy_on_matched": evidence_ok / tp if tp else None,
        "end_to_end_novelty_coverage": novelty_ok / (tp + fn) if tp + fn else None,
        "end_to_end_evidence_coverage": evidence_ok / (tp + fn) if tp + fn else None,
        "differences": details,
    }


def _validity(
    snapshot: KnowledgeGraphSnapshot, case: dict, fixture: Fixture
) -> tuple[ClaimValidity, ...]:
    intervals = {
        claim[0]: claim[4]["interval"]
        for record in [*case["history"], case["current"]]
        for claim in record.get("claims", ())
        if len(claim) > 4 and "interval" in claim[4]
    }
    if not intervals or snapshot.combined is None:
        return ()
    records = []
    for claim in snapshot.combined.claims:
        label = fixture.statement_names[claim.statement.statement_id]
        if label in intervals:
            start, end = (datetime.fromisoformat(value) for value in intervals[label])
            records.append(
                ClaimValidity(
                    source=claim.source,
                    statement_id=claim.statement.statement_id,
                    valid_from=start,
                    valid_until=end,
                    source_span=claim.statement.source_spans[0],
                )
            )
    return tuple(records)


def _registry(case: dict) -> RuleRegistry | None:
    if case.get("rule") == "dependency_window":
        rule = InferenceRule(
            rule_id="fixture_dependency_window",
            version="1",
            variables=(
                RuleVariable(name="actor", entity_types=("department",)),
                RuleVariable(name="service", entity_types=("information_system",)),
                RuleVariable(name="network", entity_types=("network",)),
                RuleVariable(name="date", literal_types=(LiteralDatatype.STRING,)),
            ),
            body=(
                RuleAtom(predicate="operates", subject="actor", object="service"),
                RuleAtom(predicate="depends_on", subject="service", object="network"),
                RuleAtom(predicate="scheduled_for", subject="network", object="date"),
            ),
            head_predicate="dependency_window",
            head_arguments=("actor", "network", "date"),
        )
    elif case.get("rule") == "servicing_window":
        rule = InferenceRule(
            rule_id="fixture_servicing_window",
            version="1",
            variables=(
                RuleVariable(name="actor", entity_types=("department",)),
                RuleVariable(name="service", entity_types=("information_system",)),
                RuleVariable(name="date", literal_types=(LiteralDatatype.STRING,)),
            ),
            body=(
                RuleAtom(predicate="operates", subject="actor", object="service"),
                RuleAtom(predicate="scheduled_for", subject="service", object="date"),
            ),
            head_predicate="servicing_window",
            head_arguments=("actor", "date"),
        )
    else:
        return None
    return RuleRegistry(version="independent-evaluation-1", rules=(rule,))


def _diagnostics(inferred: InferenceResult, fixture: Fixture, case: dict) -> list[dict]:
    checks = []
    if "gap" in case:
        checks.append({"gap": case["gap"], "ok": case["gap"] in inferred.issues})
    if "coverage" in case:
        checks.append(
            {"coverage": case["coverage"], "ok": case["coverage"] == inferred.coverage.value}
        )
    nodes = {node.node_id: node for node in inferred.proof.nodes}
    root_groups = {
        "rejected_proof": (
            root for conclusion in inferred.rejected for root in conclusion.proof_roots
        ),
        "history_proof": (
            root for conclusion in inferred.confirmed for root in conclusion.history_roots
        ),
        "current_proof": (
            root for conclusion in inferred.confirmed for root in conclusion.current_roots
        ),
    }
    for field, roots in root_groups.items():
        if field in case:
            witnesses = (_witness(nodes, root, fixture, allow_direct=True) for root in roots)
            required = frozenset(case[field])
            checks.append(
                {
                    field: case[field],
                    "ok": any(item.valid_sources and item.labels == required for item in witnesses),
                }
            )
    return [{"case": case["id"], **check} for check in checks]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--cases", type=Path, default=CASES)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    baseline_rows, rule_rows = [], []
    costs, checks = [], []
    for case in json.loads(args.cases.read_text()):
        fixture = _prepare(case)
        graph_limits = GraphLimits(max_depth=case.get("candidate_depth", 2))
        retriever = KnowledgeGraphRetriever(fixture.store, limits=graph_limits)
        build_graph = partial(
            retriever.build, SCOPE, current=fixture.current, authority=fixture.authority
        )
        snapshot, graph_ms, graph_peak = _timed(build_graph, args.repeats)
        limits = (
            InferenceLimits(max_work_items=case["work_limit"]) if "work_limit" in case else None
        )
        engine = RuleInferenceEngine(retriever, registry=_registry(case), limits=limits)
        validity = _validity(snapshot, case, fixture)
        run_baseline = partial(_baseline, snapshot, fixture, case.get("rule"))
        run_rule = partial(
            engine.infer,
            snapshot,
            current=fixture.current,
            authority=fixture.authority,
            validity=validity,
        )

        baseline, baseline_ms, baseline_peak = _timed(run_baseline, args.repeats)
        inferred, rule_ms, rule_peak = _timed(run_rule, args.repeats)
        baseline_rows.append((baseline, case))
        rule_rows.append((_predictions(inferred, fixture), case))
        costs.append(
            {
                "case": case["id"],
                "graph_ms": graph_ms,
                "graph_peak_bytes": graph_peak,
                "baseline_ms": baseline_ms,
                "rule_ms": rule_ms,
                "baseline_peak_bytes": baseline_peak,
                "rule_peak_bytes": rule_peak,
                "rule_work_items": inferred.work_items,
            }
        )
        checks.extend(_diagnostics(inferred, fixture, case))
    print(
        json.dumps(
            {
                "python": platform.python_version(),
                "repeats": args.repeats,
                "cases": len(costs),
                "baseline": _metrics(baseline_rows),
                "rule": _metrics(rule_rows),
                "gap_checks": checks,
                "median_cost": {
                    name: median(row[name] for row in costs) for name in costs[0] if name != "case"
                },
                "cost_by_case": costs,
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
