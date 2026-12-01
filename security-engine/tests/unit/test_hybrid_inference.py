import asyncio
import json
from uuid import uuid4

import pytest
from test_knowledge_graph import Fact, assertion, authority, confirm, literal
from test_rule_inference import (
    SCOPE,
    claims_for,
    literal_join_registry,
    period,
    schedule_pair,
    typed_input,
)

from security_engine.core.llm import LLMMetadata, LLMResponse, LLMResponseError
from security_engine.core.models import (
    AnalysisStatus,
    CoverageStatus,
    EntityEvidenceKind,
    IdentityLinkStatus,
    StatementPolarity,
)
from security_engine.engines.aggregation import (
    HybridInferenceEngine,
    HybridInferenceResult,
    InferenceNovelty,
    KnowledgeGraphRetriever,
    RuleInferenceEngine,
    SemanticIssue,
    SemanticLimits,
    SemanticMode,
    SemanticRejectionReason,
)
from security_engine.storage import InMemoryEvidenceStore


class FixtureClient:
    def __init__(self, proposals, *, input_tokens=400, output_tokens=90):
        self.proposals = proposals
        self.requests = []
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens

    async def generate(self, request, response_model):
        self.requests.append(request)
        doc = json.loads(request.messages[-1].content)
        result = self.proposals(doc)
        if asyncio.iscoroutine(result):
            result = await result
        return LLMResponse(
            output=response_model.model_validate_json(json.dumps({"proposals": result})),
            metadata=LLMMetadata(
                model="fixture-json-model",
                elapsed_seconds=0.0,
                input_tokens=self.input_tokens,
                output_tokens=self.output_tokens,
            ),
        )

    async def aclose(self):
        pass


def _setup(history, current, client, *, limits=None, registry=None):
    store = InMemoryEvidenceStore(initial_history_known_empty=True)
    for prior in history:
        confirm(store, prior)
    store.stage(current)
    retriever = KnowledgeGraphRetriever(store)
    engine = HybridInferenceEngine(retriever, client, limits=limits, registry=registry)
    return store, retriever, engine


def _retransmit(pending):
    return pending.model_copy(update={"operation_id": uuid4(), "event_id": uuid4()})


def _proposal(doc, predicate, role, attribute, *, counter=False, candidate_id=None):
    for ref, candidate in doc["candidates"].items():
        if candidate_id is not None and ref != candidate_id:
            continue
        anchors = {doc["claims"][ref]["predicate"]: ref for ref in candidate["support"]}
        if role in anchors and attribute in anchors:
            candidate_id = ref
            break
    else:
        raise AssertionError("expected test candidate is missing")
    evidence = [anchors[role], anchors[attribute]]
    relation, fact = (doc["claims"][ref] for ref in evidence)
    arguments = [relation["subject"], relation["object"], fact["object"]]
    if predicate == "possible_reidentification":
        del arguments[1]
    if counter:
        evidence.extend(ref for ref in candidate["claims"] if ref not in candidate["support"])
    return {
        "candidate": candidate_id,
        "predicate": predicate,
        "kind": "counterevidence" if counter else "conclusion",
        "arguments": arguments,
        "evidence": evidence,
    }


def _schedule(doc, *, counter=False):
    return _proposal(doc, "operating_schedule", "operates", "scheduled_for", counter=counter)


def _business(doc, *, counter=False, candidate_id=None):
    return _proposal(
        doc,
        "possible_business_link",
        "responsible_for",
        "budget",
        counter=counter,
        candidate_id=candidate_id,
    )


def _business_pair(*, current_status=AnalysisStatus.SUCCESS):
    history = typed_input(
        (("나래관리반", "department"), ("아지랑이정리사업", "project")),
        Fact(0, "responsible_for", 1),
        prefix="기존 이력 전용 꼬리표 오솔길",
    )
    current = typed_input(
        (("아지랑이정리사업", "project"),),
        Fact(0, "budget", literal(568)),
        status=current_status,
    )
    keys = authority(
        SCOPE,
        assertion(history, "project-568", 1),
        assertion(current, "project-568", pending=True),
    )
    return history, current, keys


def test_same_proof_and_semantic_alias_share_authoritative_novelty_and_witness():
    history, current, keys = schedule_pair()

    def make(doc):
        genuine = _schedule(doc)
        return [genuine, genuine, {**genuine, "predicate": "possible_business_link"}]

    client = FixtureClient(make)
    store, retriever, engine = _setup((history,), current, client)
    graph = retriever.build(SCOPE, authority=keys, current=current)
    original = RuleInferenceEngine(retriever).infer(graph, authority=keys, current=current)
    result = asyncio.run(engine.infer(graph, authority=keys, current=current))
    assert result.rules == original and not result.hypotheses and not result.rejected
    (match,) = result.matches
    assert match.mode is SemanticMode.CONFIRMED
    assert match.novelty is InferenceNovelty.NEW_COMBINATION
    assert match.source_views == ("H", "C")
    assert match.rule_group == "confirmed" and match.rule_index == 0
    assert match.rule_roots == result.rules.confirmed[0].proof_roots
    assert match.alternatives[0].proposal_predicate == "possible_business_link"
    assert result.metrics.calls == len(client.requests) == 1
    assert result.metrics.model == "fixture-json-model"
    assert result.metrics.input_tokens == 400 and result.metrics.output_tokens == 90
    assert result.metrics.estimated_input_tokens <= 3584 and result.metrics.selection_seconds > 0
    assert engine.is_current(result, authority=keys, current=current)
    assert not engine.is_current(result.model_copy(), authority=keys, current=current)
    assert HybridInferenceResult.model_validate_json(result.model_dump_json()) == result
    for item, pending in zip(match.evidence, (history, current), strict=True):
        claim = item.claim
        assert claim.statement in pending.analysis.statements
        assert item.citations == claim.statement.source_spans
        if claim.source.kind is EntityEvidenceKind.CONFIRMED:
            resolved = store.resolve(SCOPE, claim.evidence_reference, graph.token)
            assert (
                resolved.input.text == pending.input.text and resolved.statement == claim.statement
            )


def test_business_hypothesis_binds_original_quotes_without_sending_unrelated_history():
    history, current, keys = _business_pair()
    client = FixtureClient(lambda doc: [_business(doc)])
    _, _, engine = _setup((history,), current, client)
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    (hypothesis,) = result.hypotheses
    assert hypothesis.mode is SemanticMode.POTENTIAL
    assert hypothesis.novelty is InferenceNovelty.UNDETERMINED
    assert result.coverage is CoverageStatus.PARTIAL
    assert SemanticIssue.NOVELTY_UNVERIFIED in result.issues
    assert hypothesis.arguments[-1].literal.value == 568
    assert len(hypothesis.identity_links) == 1
    assert hypothesis.identity_links[0].status is IdentityLinkStatus.MATCH
    request = client.requests[0].messages[-1].content
    assert "기존 이력 전용 꼬리표 오솔길" not in request
    doc = json.loads(request)
    for item, pending in zip(hypothesis.evidence, (history, current), strict=True):
        original = [pending.input.text[span.start : span.end] for span in item.citations]
        row = next(row for row in doc["claims"].values() if row["quotes"] == original)
        assert row["predicate"] == item.claim.statement.predicate


def test_repeated_historical_transmission_keeps_original_semantic_evidence():
    history, current, keys = _business_pair()
    repeated = _retransmit(history)
    client = FixtureClient(lambda doc: [_business(doc)])
    store, retriever, engine = _setup((history, repeated), current, client)
    graph = retriever.build(SCOPE, authority=keys, current=current)
    original_claim, repeated_claim = graph.history.claims
    assert original_claim.subject.local_key == repeated_claim.subject.local_key
    assert original_claim.subject != repeated_claim.subject
    assert original_claim.statement == repeated_claim.statement
    assert (original_claim.source.operation_id, repeated_claim.source.operation_id) == (
        history.operation_id,
        repeated.operation_id,
    )
    for claim in (original_claim, repeated_claim):
        resolved = store.resolve(SCOPE, claim.evidence_reference, graph.token)
        assert resolved.receipt.operation_id == claim.source.operation_id
        assert resolved.input == history.input and resolved.statement == original_claim.statement
    retrieval = retriever.retrieve(graph, authority=keys, current=current)
    (candidate,) = retrieval.confirmed
    (selected_claim,) = (
        claim for claim in candidate.claims if claim.source.kind is EntityEvidenceKind.CONFIRMED
    )
    assert selected_claim.evidence_reference == original_claim.evidence_reference

    result = asyncio.run(engine.infer(graph, authority=keys, current=current))

    assert SemanticIssue.EVIDENCE_UNAVAILABLE not in result.issues
    assert result.metrics.calls == 1
    (hypothesis,) = result.hypotheses
    history_evidence, current_evidence = hypothesis.evidence
    assert history_evidence.claim == selected_claim
    assert current_evidence.claim.source.operation_id == current.operation_id
    doc = json.loads(client.requests[0].messages[-1].content)
    assert len(doc["candidates"]) == 1
    assert len(doc["claims"]) == 2


@pytest.mark.parametrize("reverse", (False, True))
@pytest.mark.parametrize(
    ("history_periods", "valid_operations", "candidate_count"),
    [
        (((2, 4), (2, 4)), (0,), 1),
        (((1, 3), (3, 5)), (0, 1), 2),
        (((2, 3), (4, 5)), (0,), 1),
        (((1, 2), (3, 4)), (1,), 1),
        (((1, 2), (4, 5)), (), 1),
    ],
    ids=("same", "both_valid", "first_valid", "last_valid", "all_conflict"),
)
def test_repeated_support_uses_temporal_alternatives(
    reverse, history_periods, valid_operations, candidate_count
):
    history, current, _ = _business_pair()
    repeated = _retransmit(history)
    records = (history, repeated)
    keys = authority(
        SCOPE,
        *(assertion(record, "project-568", 1) for record in records),
        assertion(current, "project-568", pending=True),
    )
    by_operation = {
        history.operation_id: history_periods[0],
        repeated.operation_id: history_periods[1],
        current.operation_id: (2, 4),
    }
    client = FixtureClient(
        lambda doc: [_business(doc, candidate_id=key) for key in doc["candidates"]]
    )
    store, retriever, engine = _setup(records[::-1] if reverse else records, current, client)
    graph = retriever.build(SCOPE, authority=keys, current=current)
    (path,) = retriever.retrieve(graph, authority=keys, current=current).confirmed
    validity = tuple(
        period(claim, *by_operation[claim.source.operation_id]) for claim in graph.combined.claims
    )

    result = asyncio.run(engine.infer(graph, authority=keys, current=current, validity=validity))

    doc = json.loads(client.requests[0].messages[-1].content)
    assert len(doc["candidates"]) == candidate_count
    assert all(len(candidate["support"]) == 2 for candidate in doc["candidates"].values())
    assert SemanticIssue.EVIDENCE_UNAVAILABLE not in result.issues
    if not valid_operations:
        assert not result.hypotheses
        assert result.rejected[0].reason is SemanticRejectionReason.VALIDITY_CONFLICT
        return
    assert not result.rejected
    (finding,) = result.hypotheses
    found = []
    for witness in (finding, *finding.alternatives):
        historical, pending = sorted(
            (entry.claim for entry in witness.evidence),
            key=lambda claim: claim.source.kind is EntityEvidenceKind.PENDING,
        )
        found.append(historical.source.operation_id)
        resolved = store.resolve(SCOPE, historical.evidence_reference, graph.token)
        assert resolved.input == history.input and resolved.statement == historical.statement
        assert resolved.receipt.operation_id == historical.source.operation_id
        assert pending.source.operation_id == current.operation_id
        assert period(historical, *by_operation[historical.source.operation_id]) in witness.validity
    if history_periods[0] == history_periods[1]:
        (representative,) = (
            claim for claim in path.claims if claim.source.kind is EntityEvidenceKind.CONFIRMED
        )
        assert found == [representative.source.operation_id]
    else:
        assert found == [records[index].operation_id for index in valid_operations]


def test_registered_match_cites_exact_temporal_alternative_in_independent_proof():
    history, current, _ = schedule_pair()
    repeated = _retransmit(history)
    keys = authority(
        SCOPE,
        assertion(history, "asset-01", 1),
        assertion(repeated, "asset-01", 1),
        assertion(current, "asset-01", pending=True),
    )
    client = FixtureClient(lambda doc: [_schedule(doc)])
    _, retriever, engine = _setup((history, repeated), current, client)
    graph = retriever.build(SCOPE, authority=keys, current=current)
    original, alternative, pending = graph.combined.claims
    validity = (period(original, 1, 2), period(alternative, 2, 3), period(pending, 2, 3))

    result = asyncio.run(engine.infer(graph, authority=keys, current=current, validity=validity))

    (match,) = result.matches
    assert match.rule_group == "confirmed" and not result.rejected
    conclusion = result.rules.confirmed[match.rule_index]
    (root,) = match.rule_roots
    assert root in conclusion.proof_roots
    assert set(claims_for(result.rules, root)) == {alternative, pending}
    assert {item.claim for item in match.evidence} == {alternative, pending}


def test_three_claim_path_preserves_usable_subset_without_mixing_transmissions():
    history = typed_input(
        (("T", "department"), ("P", "project"), ("B", "organization")),
        Fact(0, "responsible_for", 1),
        Fact(0, "member_of", 2),
    )
    repeated = _retransmit(history)
    current = typed_input((("P", "project"),), Fact(0, "budget", literal(568)))
    keys = authority(
        SCOPE,
        assertion(history, "project-568", 1),
        assertion(repeated, "project-568", 1),
        assertion(current, "project-568", pending=True),
    )

    def proposals(doc):
        pairs = []
        triples = []
        for key, candidate in doc["candidates"].items():
            rows = {doc["claims"][ref]["predicate"]: ref for ref in candidate["support"]}
            if "member_of" in rows:
                proposal = _business(doc, candidate_id=key)
                proposal["evidence"].append(rows["member_of"])
                triples.append(proposal)
            else:
                pairs.append(_business(doc, candidate_id=key))
        assert len(triples) == len(pairs) == 2
        (matching_triple,) = (
            item for item in triples if set(pairs[1]["evidence"]) < set(item["evidence"])
        )
        return [pairs[0], matching_triple]

    client = FixtureClient(proposals)
    _, retriever, engine = _setup(
        (history, repeated), current, client, limits=SemanticLimits(max_candidates=8)
    )
    graph = retriever.build(SCOPE, authority=keys, current=current)
    role, extra, repeated_role, repeated_extra, budget = graph.combined.claims
    validity = (
        period(role, 1, 3),
        period(extra, 3, 4),
        period(repeated_role, 2, 4),
        period(repeated_extra, 1, 2),
        period(budget, 2, 3),
    )

    result = asyncio.run(engine.infer(graph, authority=keys, current=current, validity=validity))

    (finding,) = result.hypotheses
    assert not result.rejected
    (alternative,) = finding.alternatives
    assert {item.claim for item in finding.evidence} == {role, budget}
    assert {item.claim for item in alternative.evidence} == {repeated_role, repeated_extra, budget}
    assert period(repeated_extra, 1, 2) not in alternative.validity


@pytest.mark.parametrize("proposal_order", ("ABC", "CBA", "ACB"))
def test_repeated_support_merges_same_period_witnesses_in_each_proposal_order(proposal_order):
    history = typed_input((("T", "department"), ("P", "project")), Fact(0, "responsible_for", 1))
    repeated = _retransmit(history)
    independent = typed_input(
        (("D", "department"), ("P", "project")), Fact(0, "responsible_for", 1)
    )
    current = typed_input((("P", "project"),), Fact(0, "budget", literal(568)))
    keys = authority(
        SCOPE,
        *(
            assertion(record, identifier, position)
            for record in (history, repeated, independent)
            for position, identifier in enumerate(("department", "project"))
        ),
        assertion(current, "project", pending=True),
    )

    def proposals(doc):
        by_label = {}
        repeated_labels = iter("AB")
        for key in doc["candidates"]:
            proposal = _business(doc, candidate_id=key)
            actor = doc["atoms"][proposal["arguments"][0]]["name"]
            label = "C" if actor == "D" else next(repeated_labels)
            by_label[label] = proposal
        assert set(by_label) == set("ABC")
        return [by_label[label] for label in proposal_order]

    client = FixtureClient(proposals)
    _, retriever, engine = _setup((history, repeated, independent), current, client)
    graph = retriever.build(SCOPE, authority=keys, current=current)
    first, second, other, pending = graph.combined.claims
    validity = (
        period(first, 1, 3),
        period(second, 2, 4),
        period(other, 2, 4),
        period(pending, 2, 4),
    )

    result = asyncio.run(engine.infer(graph, authority=keys, current=current, validity=validity))

    (finding,) = result.hypotheses
    assert not result.rejected
    assert len(finding.alternatives) == 2
    actual = {
        entry.claim
        for witness in (finding, *finding.alternatives)
        for entry in witness.evidence
        if entry.claim.source.kind is EntityEvidenceKind.CONFIRMED
    }
    assert actual == {first, second, other}


@pytest.mark.parametrize("period_case", ("unannotated", "same_period", "different_period"))
def test_repeated_historical_counterpoint_keeps_each_distinct_validity(period_case):
    owner, current, _ = _business_pair()
    opposing = typed_input(
        (("아지랑이정리사업", "project"),),
        Fact(0, "budget", literal(568), polarity=StatementPolarity.NEGATIVE),
    )
    repeated = _retransmit(opposing)
    keys = authority(
        SCOPE,
        assertion(owner, "project-568", 1),
        assertion(opposing, "project-568"),
        assertion(current, "project-568", pending=True),
    )
    client = FixtureClient(lambda doc: [_business(doc)])
    _, retriever, engine = _setup((owner, opposing, repeated), current, client)
    graph = retriever.build(SCOPE, authority=keys, current=current)
    role, first, second, budget = graph.combined.claims
    distinct_validity = period_case == "different_period"
    validity = ()
    if period_case != "unannotated":
        first_validity = period(first, 1, 2) if distinct_validity else period(first, 2, 3)
        second_validity = period(second, 2, 3)
        span = second_validity.source_span
        second_validity = second_validity.model_copy(
            update={"source_span": span.model_copy(update={"start": span.start + 1})}
        )
        validity = (period(role, 2, 3), first_validity, second_validity, period(budget, 2, 3))

    result = asyncio.run(engine.infer(graph, authority=keys, current=current, validity=validity))

    assert SemanticIssue.VALIDITY_UNAVAILABLE not in result.issues
    doc = json.loads(client.requests[0].messages[-1].content)
    assert len(doc["candidates"]) == 1
    assert len(doc["claims"]) == (4 if distinct_validity else 3)
    (hypothesis,) = result.hypotheses
    (related,) = hypothesis.related_evidence
    expected = second if distinct_validity else first
    assert related.claim.evidence_reference == expected.evidence_reference


@pytest.mark.parametrize("object_kind", ("entity", "literal"))
@pytest.mark.parametrize("alternate_support", (False, True))
def test_repeated_counterpoint_preserves_later_original_with_logical_identity(
    object_kind, alternate_support
):
    department = ("개발", "department")
    project = ("가을", "project")
    if object_kind == "entity":
        history = typed_input(
            (department, project),
            Fact(0, "responsible_for", 1),
            Fact(0, "responsible_for", 1, polarity=StatementPolarity.NEGATIVE),
        )
        current = typed_input((project,), Fact(0, "budget", literal(568)))
        history_project, current_project = 1, 0
    else:
        history = typed_input(
            (project,),
            Fact(0, "budget", literal(568)),
            Fact(0, "budget", literal(568), polarity=StatementPolarity.NEGATIVE),
        )
        current = typed_input((department, project), Fact(0, "responsible_for", 1))
        history_project, current_project = 0, 1
    repeated = _retransmit(history)
    keys = authority(
        SCOPE,
        assertion(history, "project-568", history_project),
        assertion(repeated, "project-568", history_project),
        assertion(current, "project-568", current_project, pending=True),
    )
    client = FixtureClient(
        lambda doc: [_business(doc, candidate_id=key) for key in doc["candidates"]]
    )
    store, retriever, engine = _setup((history, repeated), current, client)
    graph = retriever.build(SCOPE, authority=keys, current=current)
    first, early_negation, second, overlapping_negation, pending = graph.combined.claims
    validity = (
        period(first, 2, 4),
        period(early_negation, 1, 2),
        period(second, *((3, 5) if alternate_support else (2, 4))),
        period(overlapping_negation, 3, 4),
        period(pending, 3, 4),
    )

    result = asyncio.run(engine.infer(graph, authority=keys, current=current, validity=validity))

    (finding,) = result.hypotheses
    assert not result.rejected
    assert len(finding.alternatives) == int(alternate_support), result.issues
    for witness in (finding, *finding.alternatives):
        (opposing,) = witness.related_evidence
        assert opposing.claim == overlapping_negation
        assert opposing.citations == overlapping_negation.statement.source_spans
        resolved = store.resolve(SCOPE, opposing.claim.evidence_reference, graph.token)
        assert resolved.receipt.operation_id == repeated.operation_id
        assert witness.counterpoint_alignments == ((),)
    doc = json.loads(client.requests[0].messages[-1].content)
    assert sum(row["polarity"] == "negative" for row in doc["claims"].values()) == 2


@pytest.mark.parametrize(
    ("limits", "issue"),
    [
        (SemanticLimits(max_candidates=1), SemanticIssue.CANDIDATE_LIMIT),
        (SemanticLimits(max_input_tokens=2800), SemanticIssue.TOKEN_LIMIT),
    ],
)
def test_repeated_support_selection_limit_reports_unchecked_alternatives(limits, issue):
    history, current, keys = _business_pair()
    repeated = _retransmit(history)
    client = FixtureClient(lambda doc: [_business(doc)])
    _, retriever, engine = _setup((history, repeated), current, client, limits=limits)
    graph = retriever.build(SCOPE, authority=keys, current=current)
    first, second, pending = graph.combined.claims
    validity = (period(first, 2, 4), period(second, 3, 5), period(pending, 3, 4))

    result = asyncio.run(engine.infer(graph, authority=keys, current=current, validity=validity))

    assert issue in result.issues
    assert result.coverage is CoverageStatus.PARTIAL
    (finding,) = result.hypotheses
    assert not finding.alternatives
    doc = json.loads(client.requests[0].messages[-1].content)
    assert len(doc["candidates"]) == 1


def test_repeated_support_work_limit_reports_unchecked_alternative():
    history, current, keys = _business_pair()
    records = (history, *(_retransmit(history) for _ in range(3)))
    client = FixtureClient(lambda doc: [_business(doc)])
    _, retriever, limited = _setup(
        records, current, client, limits=SemanticLimits(max_work_items=70)
    )
    graph = retriever.build(SCOPE, authority=keys, current=current)
    *historical, pending = graph.combined.claims
    validity = (
        *(period(claim, month, month + 1) for month, claim in enumerate(historical, start=1)),
        period(pending, 4, 5),
    )

    limited_result = asyncio.run(
        limited.infer(graph, authority=keys, current=current, validity=validity)
    )
    full = HybridInferenceEngine(retriever, client)
    result = asyncio.run(full.infer(graph, authority=keys, current=current, validity=validity))

    assert limited_result.coverage is CoverageStatus.PARTIAL
    assert SemanticIssue.WORK_LIMIT in limited_result.issues
    assert limited_result.rules == result.rules
    assert not limited_result.hypotheses
    (finding,) = result.hypotheses
    assert finding.evidence[0].claim == historical[-1]


@pytest.mark.parametrize("identity_status", ("no_match", "unresolved", "revoked"))
def test_temporal_alternatives_keep_issued_cross_input_identity_policy(identity_status):
    history, current, issued_keys = _business_pair()
    repeated = _retransmit(history)
    history_key = assertion(history, "project-568", 1)
    current_key = assertion(current, "different-project", pending=True)
    keys = (
        authority(SCOPE, history_key, current_key)
        if identity_status == "no_match"
        else authority(SCOPE, history_key)
    )
    client = FixtureClient(lambda doc: [_business(doc)])
    _, retriever, engine = _setup((history, repeated), current, client)
    if identity_status == "revoked":
        issued = retriever.build(SCOPE, authority=issued_keys, current=current)
        stale = asyncio.run(engine.infer(issued, authority=keys, current=current))
        assert stale.issues == (SemanticIssue.STALE_SNAPSHOT,)
        assert not stale.hypotheses and not client.requests
    graph = retriever.build(SCOPE, authority=keys, current=current)
    first, second, pending = graph.combined.claims
    validity = (period(first, 1, 2), period(second, 2, 3), period(pending, 2, 3))

    result = asyncio.run(engine.infer(graph, authority=keys, current=current, validity=validity))

    if identity_status == "no_match":
        assert not result.hypotheses and not client.requests
        return
    (finding,) = result.hypotheses
    assert finding.mode is SemanticMode.POTENTIAL
    assert {link.status for link in finding.identity_links} == {IdentityLinkStatus.UNRESOLVED}
    assert finding.evidence[0].claim == second


def test_out_of_scope_retransmission_cannot_supply_a_temporal_alternative():
    history, current, keys = _business_pair()
    foreign_scope = SCOPE.model_copy(update={"recipient_scope_id": "rule-tests-other-recipient"})
    foreign = _retransmit(history).model_copy(update={"scope": foreign_scope})
    client = FixtureClient(lambda doc: [_business(doc)])
    _, retriever, engine = _setup((history, foreign), current, client)
    graph = retriever.build(SCOPE, authority=keys, current=current)
    (outside,) = retriever.build(foreign_scope).history.claims
    first, pending = graph.combined.claims
    validity = (period(first, 1, 2), period(outside, 2, 3), period(pending, 2, 3))

    result = asyncio.run(engine.infer(graph, authority=keys, current=current, validity=validity))

    assert not result.hypotheses
    assert SemanticIssue.VALIDITY_UNAVAILABLE in result.issues
    assert result.rejected[0].reason is SemanticRejectionReason.VALIDITY_CONFLICT


def test_registered_cross_predicate_value_join_does_not_repeat_retransmitted_candidate():
    history = typed_input(
        (("인디고자료반", "department"),), Fact(0, "support_key", literal("fixture label"))
    )
    current = typed_input(
        (("여울자료반", "department"),), Fact(0, "active_key", literal("fixture label"))
    )

    def make(doc):
        candidate_id, candidate = next(iter(doc["candidates"].items()))
        _, current_id = candidate["support"]
        row = doc["claims"][current_id]
        return [
            {
                "candidate": candidate_id,
                "predicate": "alignment",
                "kind": "conclusion",
                "arguments": [row["subject"], row["object"]],
                "evidence": candidate["support"],
            }
        ]

    client = FixtureClient(make)
    _, _, engine = _setup(
        (history, _retransmit(history)), current, client, registry=literal_join_registry()
    )
    result = asyncio.run(engine.evaluate(SCOPE, current=current))

    doc = json.loads(client.requests[0].messages[-1].content)
    assert len(doc["candidates"]) == 1
    assert len(doc["claims"]) == 2
    (match,) = result.matches
    assert match.evidence[0].claim.source.operation_id == history.operation_id


def test_current_refutation_cannot_use_retransmitted_claim_as_two_premises():
    department = (("여울자료반", "department"),)
    label = literal("fixture label")
    history = typed_input(department, Fact(0, "support_key", label))
    current = typed_input(
        department, Fact(0, "support_key", label, polarity=StatementPolarity.NEGATIVE)
    )
    keys = authority(
        SCOPE, assertion(history, "department-1"), assertion(current, "department-1", pending=True)
    )
    registry = literal_join_registry()
    (rule,) = registry.rules
    first, second = rule.body
    same_predicate = second.model_copy(update={"predicate": first.predicate})
    rule = rule.model_copy(update={"body": (first, same_predicate)})
    registry = registry.model_copy(update={"rules": (rule,)})
    client = FixtureClient(lambda _doc: [])
    _, retriever, engine = _setup(
        (history, _retransmit(history)), current, client, registry=registry
    )
    graph = retriever.build(SCOPE, authority=keys, current=current)
    original, repeated, opposing = graph.combined.claims
    validity = (period(original, 1, 4), period(repeated, 2, 4), period(opposing, 2, 3))

    result = asyncio.run(engine.infer(graph, authority=keys, current=current, validity=validity))

    assert result.metrics.calls == 0 and not client.requests
    assert SemanticIssue.UNSUPPORTED_CANDIDATE in result.issues


def test_partial_identity_can_support_review_but_does_not_gain_verification():
    history, current, keys = _business_pair(current_status=AnalysisStatus.PARTIAL)
    client = FixtureClient(lambda doc: [_business(doc)])
    _, _, engine = _setup((history,), current, client)
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    (hypothesis,) = result.hypotheses
    assert result.coverage is CoverageStatus.PARTIAL
    assert not result.matches and hypothesis.novelty is InferenceNovelty.UNDETERMINED
    assert hypothesis.identity_links[0].status is IdentityLinkStatus.UNRESOLVED


def test_reidentification_requires_a_grounded_person_role_and_identifying_attribute():
    history = typed_input(
        (("가상인물 새라", "person"), ("곰솔조사사업", "project")),
        Fact(0, "responsible_for", 1),
    )
    current = typed_input(
        (("곰솔조사사업", "project"),), Fact(0, "identifier", literal("가상 별칭 구름풀-012"))
    )
    keys = authority(
        SCOPE,
        assertion(history, "project-fixture-012", 1),
        assertion(current, "project-fixture-012", pending=True),
    )

    def make(doc):
        original = _proposal(doc, "possible_reidentification", "responsible_for", "identifier")
        return [original, {**original, "arguments": original["arguments"][::-1]}]

    _, _, engine = _setup((history,), current, FixtureClient(make))
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    (hypothesis,) = result.hypotheses
    (rejected,) = result.rejected
    assert hypothesis.arguments[0].entity.entity_id == history.analysis.entities[0].entity_id
    assert hypothesis.arguments[1].literal.value == "가상 별칭 구름풀-012"
    assert rejected.reason is SemanticRejectionReason.UNSUPPORTED_ARGUMENTS


def test_unissued_references_and_unknown_predicates_cannot_create_findings():
    history, current, keys = schedule_pair()

    def make(doc):
        actual = _schedule(doc)
        return [
            {**actual, "candidate": "c999"},
            {**actual, "evidence": ["s999", *actual["evidence"]]},
            {**actual, "arguments": ["e999", *actual["arguments"][1:]]},
            {**actual, "arguments": [*actual["arguments"][:2], "v999"]},
            {**actual, "evidence": [*actual["evidence"], actual["evidence"][0]]},
            {**actual, "predicate": "invented_fixture_claim"},
        ]

    _, _, engine = _setup((history,), current, FixtureClient(make))
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    assert len(result.rules.confirmed) == 1
    assert not result.matches and not result.hypotheses and not result.counterevidence
    assert [item.reason for item in result.rejected] == [
        *([SemanticRejectionReason.UNKNOWN_REFERENCE] * 4),
        SemanticRejectionReason.DUPLICATE_REFERENCE,
        SemanticRejectionReason.UNSUPPORTED_PREDICATE,
    ]
    assert "invented_fixture_claim" not in result.model_dump_json()


def test_mismatched_citations_cannot_attest_to_missing_independent_proof():
    history, current, keys = schedule_pair(
        additional=(Fact(0, "operates", 1, polarity=StatementPolarity.NEGATIVE),)
    )
    client = FixtureClient(lambda doc: [_schedule(doc), _schedule(doc, counter=True)])
    _, _, engine = _setup((history,), current, client)
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    assert not result.rules.confirmed and len(result.rules.rejected) == 1 and not result.matches
    assert result.rejected[0].reason is SemanticRejectionReason.RULE_EVIDENCE_MISMATCH
    (candidate,) = result.counterevidence
    assert candidate.mode is SemanticMode.POTENTIAL and candidate.rule_group == "rejected"
    assert any(not item.claim.eligible for item in candidate.related_evidence)


@pytest.mark.parametrize("repeat_history", (False, True))
def test_current_only_refutation_can_use_linked_history_without_novelty_claim(repeat_history):
    history = typed_input(
        (("마루총괄반", "department"), ("비누꽃정리사업", "project")),
        Fact(0, "responsible_for", 1),
        Fact(1, "budget", literal(221)),
    )
    current = typed_input(
        (("비누꽃정리사업", "project"),),
        Fact(0, "budget", literal(221), polarity=StatementPolarity.NEGATIVE),
    )
    keys = authority(
        SCOPE, assertion(history, "project-221", 1), assertion(current, "project-221", pending=True)
    )
    client = FixtureClient(lambda doc: [_business(doc, counter=True), _business(doc)])
    records = (history, _retransmit(history)) if repeat_history else (history,)
    _, _, engine = _setup(records, current, client)
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    assert result.metrics.calls == 1 and not result.hypotheses
    doc = json.loads(client.requests[0].messages[-1].content)
    assert len(doc["candidates"]) == 1
    assert len(doc["claims"]) == 3
    (counter,) = result.counterevidence
    assert counter.source_views == ("H", "C")
    assert counter.novelty is InferenceNovelty.UNDETERMINED
    assert all(
        item.claim.source.operation_id == history.operation_id for item in counter.evidence[:2]
    )
    assert counter.related_evidence[0].claim.source.kind is EntityEvidenceKind.PENDING
    assert counter.counterpoint_alignments[0][0].status is IdentityLinkStatus.MATCH
    assert result.rejected[0].reason is SemanticRejectionReason.NOT_CROSS_VIEW


def test_counterpoint_must_overlap_joint_not_individual_premise_interval():
    history = typed_input(
        (("소나기운영반", "department"), ("조약돌정리사업", "project")),
        Fact(0, "responsible_for", 1),
        Fact(1, "budget", literal(889)),
    )
    current = typed_input(
        (("조약돌정리사업", "project"),),
        Fact(0, "budget", literal(889), polarity=StatementPolarity.NEGATIVE),
    )
    keys = authority(
        SCOPE, assertion(history, "project-889", 1), assertion(current, "project-889", pending=True)
    )
    client = FixtureClient(lambda doc: [_business(doc, counter=True)])
    _, retriever, engine = _setup((history,), current, client)
    snapshot = retriever.build(SCOPE, authority=keys, current=current)
    role, budget, opposing = snapshot.combined.claims
    validity = (period(role, 2, 3), period(budget, 1, 4), period(opposing, 1, 2))
    result = asyncio.run(engine.infer(snapshot, authority=keys, current=current, validity=validity))
    assert result.metrics.calls == 1 and not result.counterevidence
    assert result.rejected[0].reason is SemanticRejectionReason.INSUFFICIENT_EVIDENCE


def test_incompatible_unresolved_counterpoint_cannot_join_known_distinct_projects():
    same_name = ("풀잎모니터링사업", "project")
    owner = typed_input((("벚꽃자료반", "department"), same_name), Fact(0, "responsible_for", 1))
    unverified = typed_input((same_name,), Fact(0, "budget", literal(745)))
    current = typed_input(
        (same_name,), Fact(0, "budget", literal(745), polarity=StatementPolarity.NEGATIVE)
    )
    keys = authority(
        SCOPE,
        assertion(owner, "known-project-1", 1),
        assertion(current, "known-project-2", pending=True),
    )
    client = FixtureClient(lambda doc: [_business(doc, counter=True)])
    _, _, engine = _setup((owner, unverified), current, client)
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    assert result.metrics.calls == 1 and not result.counterevidence
    assert result.rejected[0].reason is SemanticRejectionReason.INSUFFICIENT_EVIDENCE
    links = [
        link["status"]
        for item in json.loads(client.requests[0].messages[-1].content)["candidates"].values()
        for link in item["links"]
    ]
    assert links.count("unresolved") == 2 and links.count("no_match") == 1


def test_unrelated_object_negation_cannot_be_used_against_confirmed_rule():
    history = typed_input(
        (
            ("루리운영단", "department"),
            ("버들서버", "information_system"),
            ("매화서버", "information_system"),
        ),
        Fact(0, "operates", 1),
        Fact(0, "operates", 2, polarity=StatementPolarity.NEGATIVE),
    )
    current = typed_input(
        (("버들서버", "information_system"),), Fact(0, "scheduled_for", literal("2041-07-22"))
    )
    keys = authority(
        SCOPE,
        assertion(history, "asset-willow", 1),
        assertion(current, "asset-willow", pending=True),
    )
    client = FixtureClient(lambda doc: [_schedule(doc, counter=True)])
    _, _, engine = _setup((history,), current, client)
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    assert len(result.rules.confirmed) == 1 and not result.counterevidence
    assert result.rejected[0].reason is SemanticRejectionReason.INSUFFICIENT_EVIDENCE
    assert "매화서버" not in client.requests[0].messages[-1].content


def test_literal_only_join_does_not_consume_the_only_semantic_candidate_slot():
    history = typed_input(
        (("연보라운영단", "department"), ("들풀사업", "project"), ("가상인물 교린", "person")),
        Fact(2, "color", literal("초록")),
        Fact(0, "responsible_for", 1),
    )
    current = typed_input(
        (("들풀사업", "project"), ("가상인물 나연", "person")),
        Fact(1, "color", literal("초록")),
        Fact(0, "budget", literal(802)),
    )
    keys = authority(
        SCOPE,
        assertion(history, "project-wild", 1),
        assertion(current, "project-wild", pending=True),
    )
    client = FixtureClient(lambda doc: [_business(doc)])
    _, _, engine = _setup((history,), current, client, limits=SemanticLimits(max_candidates=1))
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    assert len(result.hypotheses) == 1
    assert "color" not in client.requests[0].messages[-1].content
    assert SemanticIssue.UNSUPPORTED_CANDIDATE in result.issues


def test_conflicting_explicit_intervals_reject_standalone_hypothesis():
    history, current, keys = _business_pair()
    client = FixtureClient(lambda doc: [_business(doc)])
    _, retriever, engine = _setup((history,), current, client)
    snapshot = retriever.build(SCOPE, authority=keys, current=current)
    first, second = snapshot.combined.claims
    intervals = (period(first, 1, 2), period(second, 3, 4))
    result = asyncio.run(
        engine.infer(snapshot, authority=keys, current=current, validity=intervals)
    )
    assert not result.hypotheses
    assert result.rejected[0].reason is SemanticRejectionReason.VALIDITY_CONFLICT
    assert engine.is_current(result, authority=keys, current=current, validity=intervals)
    assert not engine.is_current(result, authority=keys, current=current, validity=intervals[:-1])


def test_changed_history_during_model_call_invalidates_both_result_sources():
    history, current, keys = schedule_pair()

    def mutate(doc):
        confirm(store, current)
        return [_schedule(doc)]

    client = FixtureClient(mutate)
    store, _, engine = _setup((history,), current, client)
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    assert result.metrics.calls == 1 and result.coverage is CoverageStatus.FAILED
    assert not result.matches and not result.hypotheses and not result.rules.confirmed
    assert result.rules.snapshot.token is None and SemanticIssue.STALE_SNAPSHOT in result.issues
    assert not engine.is_current(result, authority=keys, current=current)


@pytest.mark.parametrize(
    ("limits", "expected"),
    [
        (SemanticLimits(max_calls=0), SemanticIssue.CALL_LIMIT),
        (SemanticLimits(max_input_tokens=500), SemanticIssue.TOKEN_LIMIT),
        (SemanticLimits(max_quote_bytes=10), SemanticIssue.CONTEXT_LIMIT),
        (SemanticLimits(max_work_items=1), SemanticIssue.WORK_LIMIT),
    ],
)
def test_selection_limits_return_rule_result_and_visible_coverage_gap(limits, expected):
    history, current, keys = schedule_pair()
    client = FixtureClient(lambda doc: [_schedule(doc)])
    _, _, engine = _setup((history,), current, client, limits=limits)
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    assert len(result.rules.confirmed) == 1 and result.coverage is CoverageStatus.PARTIAL
    assert expected in result.issues and not result.metrics.calls and not client.requests


def test_model_deadline_and_limit_diagnostics_preserve_verified_rules():
    history, current, keys = schedule_pair()

    async def slow(_doc):
        await asyncio.sleep(10)
        return []

    clients = (
        (FixtureClient(slow), SemanticLimits(timeout_seconds=0.1), SemanticIssue.DEADLINE),
        (
            FixtureClient(lambda doc: [_schedule(doc)], output_tokens=513),
            None,
            SemanticIssue.TOKEN_LIMIT,
        ),
    )
    for client, limits, expected in clients:
        _, _, engine = _setup((history,), current, client, limits=limits)
        result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
        assert len(result.rules.confirmed) == 1 and not result.matches
        assert result.metrics.calls == 1 and expected in result.issues


def test_control_delimiters_are_data_and_invalid_model_shapes_do_not_change_rule_result():
    marker = "<|fixture-marker|> 가상 색상 예시"
    history, current, keys = schedule_pair(
        additional=(Fact(0, "operates", 1, polarity=StatementPolarity.NEGATIVE),),
        schedule=marker,
    )

    def malformed(doc):
        return [{**_schedule(doc), "explanation": "untrusted text"}]

    client = FixtureClient(malformed)
    _, _, engine = _setup((history,), current, client)
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    assert SemanticIssue.INVALID_RESPONSE in result.issues
    sent = client.requests[0].messages[-1].content
    assert "<|" not in sent and "\\u003c\\u007c" in sent
    assert any(atom.get("value") == marker for atom in json.loads(sent)["atoms"].values())
    assert "untrusted text" not in result.model_dump_json()


def test_provider_schema_error_keeps_original_rule_conclusion_and_reports_gap():
    history, current, keys = schedule_pair()

    def invalid(_doc):
        raise LLMResponseError("schema")

    client = FixtureClient(invalid)
    _, _, engine = _setup((history,), current, client)
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    assert SemanticIssue.INVALID_RESPONSE in result.issues
    assert not result.hypotheses and not result.matches and len(result.rules.confirmed) == 1
