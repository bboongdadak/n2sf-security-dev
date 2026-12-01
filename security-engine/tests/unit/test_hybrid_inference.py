import asyncio
import json

import pytest
from test_knowledge_graph import Fact, assertion, authority, confirm, literal
from test_rule_inference import SCOPE, period, schedule_pair, typed_input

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


def _setup(history, current, client, *, limits=None):
    store = InMemoryEvidenceStore(initial_history_known_empty=True)
    for prior in history:
        confirm(store, prior)
    store.stage(current)
    retriever = KnowledgeGraphRetriever(store)
    engine = HybridInferenceEngine(retriever, client, limits=limits)
    return store, retriever, engine


def _proposal(doc, predicate, role, attribute, *, counter=False):
    for ref, candidate in doc["candidates"].items():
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


def _business(doc, *, counter=False):
    return _proposal(doc, "possible_business_link", "responsible_for", "budget", counter=counter)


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


def test_current_only_refutation_can_use_linked_history_without_novelty_claim():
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
    _, _, engine = _setup((history,), current, client)
    result = asyncio.run(engine.evaluate(SCOPE, authority=keys, current=current))
    assert result.metrics.calls == 1 and not result.hypotheses
    (counter,) = result.counterevidence
    assert counter.source_views == ("H", "C")
    assert counter.novelty is InferenceNovelty.UNDETERMINED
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
