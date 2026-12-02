from datetime import UTC, datetime
from uuid import uuid4

import pytest
from test_knowledge_graph import Fact, assertion, authority, confirm, literal, make_input

from security_engine.core.models import (
    AnalysisStatus,
    CoverageIssue,
    CoverageStatus,
    EntityEvidenceKind,
    IdentityIssue,
    IdentityLinkStatus,
    LiteralDatatype,
    ScopeKey,
    StatementPolarity,
)
from security_engine.engines.aggregation import (
    DEFAULT_INFERENCE_REGISTRY,
    ClaimValidity,
    GraphLimits,
    InferenceIssue,
    InferenceLimits,
    InferenceNovelty,
    InferenceResult,
    InferenceRule,
    KnowledgeGraphRetriever,
    RuleAtom,
    RuleInferenceEngine,
    RuleRegistry,
    RuleVariable,
)
from security_engine.storage import InMemoryEvidenceStore

SCOPE = ScopeKey(
    organization_id="rule-tests-organization",
    principal_id="rule-tests-principal",
    session_id="rule-tests-session",
    recipient_scope_id="rule-tests-recipient",
)


def typed_input(descriptions, *facts, **kwargs):
    names, types = zip(*descriptions, strict=True)
    pending = make_input(SCOPE, names, *facts, **kwargs)
    analysis = pending.analysis
    entities = tuple(
        entity.model_copy(update={"entity_type": kind})
        for entity, kind in zip(analysis.entities, types, strict=True)
    )
    kinds = {mention: entity.entity_type for entity in entities for mention in entity.mention_ids}
    mentions = tuple(
        mention.model_copy(update={"entity_type": kinds[mention.mention_id]})
        for mention in analysis.mentions
    )
    return pending.model_copy(
        update={
            "analysis": analysis.model_copy(update={"entities": entities, "mentions": mentions})
        }
    )


def engine_for(history, current, *, limits=None, registry=None, graph_limits=None):
    store = InMemoryEvidenceStore(initial_history_known_empty=True)
    for record in history:
        confirm(store, record)
    store.stage(current)
    retriever = KnowledgeGraphRetriever(store, limits=graph_limits)
    return store, retriever, RuleInferenceEngine(retriever, limits=limits, registry=registry)


def schedule_pair(*, additional=(), schedule="2044-10-02", status=AnalysisStatus.SUCCESS):
    history = typed_input(
        (("초록부서", "department"), ("노을시스템", "information_system")),
        Fact(0, "operates", 1),
        *additional,
    )
    current = typed_input(
        (("노을시스템", "information_system"),),
        Fact(0, "scheduled_for", literal(schedule)),
        status=status,
    )
    keys = authority(
        SCOPE,
        assertion(history, "asset-01", 1),
        assertion(current, "asset-01", pending=True),
    )
    return history, current, keys


def claims_for(result, root):
    node = result.proof.nodes[root]
    if node.claim is not None:
        return (node.claim,)
    return tuple(claim for child in node.children for claim in claims_for(result, child))


def test_new_schedule_uses_strict_rule_with_scoped_provenance():
    history, current, keys = schedule_pair()
    store, _, engine = engine_for((history,), current, graph_limits=GraphLimits(max_depth=0))
    before = store.snapshot(SCOPE)
    result = engine.evaluate(SCOPE, authority=keys, current=current)
    assert result.coverage is CoverageStatus.COMPLETE
    assert not result.history and not result.current and not result.potential
    (item,) = result.confirmed
    assert item.predicate == "operating_schedule"
    assert item.novelty is InferenceNovelty.NEW_COMBINATION
    assert item.arguments[0].entity.entity_id == history.analysis.entities[0].entity_id
    assert item.arguments[2].literal.value == "2044-10-02"
    assert item.valid_from is None and item.valid_until is None
    (root,) = item.proof_roots
    assert result.proof.nodes[root].rule_id == "operating_schedule"
    claims = claims_for(result, root)
    assert {claim.source.input_id for claim in claims} == {
        history.input.input_id,
        current.input.input_id,
    }
    assert any(
        node.identity_link and node.identity_link.status is IdentityLinkStatus.MATCH
        for node in result.proof.nodes
    )
    assert engine.is_current(result, authority=keys, current=current)
    assert not engine.is_current(result.model_copy(), authority=keys, current=current)
    assert InferenceResult.model_validate_json(result.model_dump_json()) == result
    assert store.snapshot(SCOPE) == before


@pytest.mark.parametrize("value", ["2044-9-02", "2043-02-29", "20441002", "Oct 2", 20441002])
def test_wrong_date_values_never_meet_registered_precondition(value):
    history, current, keys = schedule_pair(schedule=value)
    _, _, engine = engine_for((history,), current)
    result = engine.evaluate(SCOPE, authority=keys, current=current)
    assert not result.confirmed and not result.potential


@pytest.mark.parametrize("current_predicate", ["connected_to", "uses", "member_of"])
def test_path_does_not_create_unregistered_transitivity(current_predicate):
    history = typed_input(
        (("초롱부서", "department"), ("새벽장치", "device")),
        Fact(0, current_predicate, 1),
    )
    current = typed_input(
        (("새벽장치", "device"), ("유리장치", "device")),
        Fact(0, current_predicate, 1),
    )
    keys = authority(
        SCOPE, assertion(history, "device-01", 1), assertion(current, "device-01", pending=True)
    )
    _, _, engine = engine_for((history,), current)
    result = engine.evaluate(SCOPE, current=current, authority=keys)
    assert not result.confirmed and not result.potential


def test_partial_analysis_does_not_discard_verified_conclusion_or_assert_novelty():
    history, current, keys = schedule_pair(status=AnalysisStatus.PARTIAL)
    _, _, engine = engine_for((history,), current)
    result = engine.evaluate(SCOPE, authority=keys, current=current)
    (item,) = result.potential
    assert item.novelty is InferenceNovelty.UNDETERMINED
    assert result.coverage is CoverageStatus.PARTIAL
    assert CoverageIssue.ANALYSIS_PARTIAL in result.coverage_issues

    local = typed_input(
        (("도토리센터", "department"), ("별빛장치", "device")),
        Fact(0, "operates", 1),
        Fact(1, "scheduled_for", literal("2044-10-02")),
        status=AnalysisStatus.PARTIAL,
    )
    _, _, local_engine = engine_for((), local)
    local_result = local_engine.evaluate(SCOPE, current=local)
    (confirmed,) = local_result.confirmed
    assert confirmed.novelty is InferenceNovelty.CURRENT
    assert local_result.coverage is CoverageStatus.PARTIAL


def test_certain_explicit_negation_is_checked_and_returned_with_rejection():
    history, current, keys = schedule_pair(
        additional=(Fact(0, "operates", 1, polarity=StatementPolarity.NEGATIVE),)
    )
    _, _, engine = engine_for((history,), current)
    result = engine.evaluate(SCOPE, current=current, authority=keys)
    assert not result.confirmed and not result.potential
    (item,) = result.rejected
    assert InferenceIssue.CONFLICTING_CLAIMS in result.issues
    assert any(
        claim.statement.polarity is StatementPolarity.NEGATIVE
        for claim in claims_for(result, item.proof_roots[0])
    )


def period(claim, month, end):
    return ClaimValidity(
        source=claim.source,
        statement_id=claim.statement.statement_id,
        source_span=claim.statement.source_spans[0],
        valid_from=datetime(2044, month, 1, tzinfo=UTC),
        valid_until=datetime(2044, end, 1, tzinfo=UTC),
    )


@pytest.mark.parametrize("coherent_retransmission", (False, True))
def test_rule_does_not_mix_temporal_premises_from_same_payload_transmissions(
    coherent_retransmission,
):
    history, current, _ = schedule_pair(additional=(Fact(1, "rank", literal(4)),))
    repeated = history.model_copy(update={"operation_id": uuid4(), "event_id": uuid4()})
    keys = authority(
        SCOPE,
        assertion(history, "asset-01", 1),
        assertion(repeated, "asset-01", 1),
        assertion(current, "asset-01", pending=True),
    )
    default = DEFAULT_INFERENCE_REGISTRY.rules[0]
    rule = default.model_copy(
        update={
            "variables": (
                *default.variables,
                RuleVariable(name="rank", literal_types=(LiteralDatatype.INTEGER,)),
            ),
            "body": (*default.body, RuleAtom(predicate="rank", subject="target", object="rank")),
        }
    )
    registry = RuleRegistry(version="rule-fixture", rules=(rule,))
    _, retriever, engine = engine_for((history, repeated), current, registry=registry)
    snapshot = retriever.build(SCOPE, authority=keys, current=current)
    initial_role, initial_rank, repeated_role, repeated_rank, pending = snapshot.combined.claims
    validity = (
        period(initial_role, 2, 3),
        period(initial_rank, 1, 2),
        period(repeated_role, *((2, 3) if coherent_retransmission else (3, 4))),
        period(repeated_rank, 2, 3),
        period(pending, 2, 3),
    )

    result = engine.infer(snapshot, authority=keys, current=current, validity=validity)

    assert InferenceIssue.VALIDITY_CONFLICT in result.issues
    if not coherent_retransmission:
        assert not result.confirmed
        return
    (finding,) = result.confirmed
    (root,) = finding.proof_roots
    assert set(claims_for(result, root)) == {repeated_role, repeated_rank, pending}


@pytest.mark.parametrize(
    ("negative_end", "outcome"), [(2, "confirmed"), (4, "potential"), (5, "rejected")]
)
def test_body_refutation_applies_to_entire_join_envelope_only(negative_end, outcome):
    history, current, keys = schedule_pair(
        additional=(Fact(0, "operates", 1, polarity=StatementPolarity.NEGATIVE),)
    )
    _, retriever, engine = engine_for((history,), current)
    snapshot = retriever.build(SCOPE, current=current, authority=keys)
    plus, minus, date_claim = snapshot.combined.claims
    times = (period(plus, 1, 5), period(minus, 1, negative_end), period(date_claim, 3, 5))
    result = engine.infer(snapshot, current=current, authority=keys, validity=times)
    (conclusion,) = getattr(result, outcome)
    assert conclusion.valid_from.month == 3 and conclusion.valid_until.month == 5
    assert sum(map(len, (result.confirmed, result.potential, result.rejected))) == 1
    assert engine.is_current(result, authority=keys, current=current, validity=times[::-1])
    assert not engine.is_current(result, authority=keys, current=current, validity=times[:-1])


def test_disjoint_explicit_intervals_are_rejected_and_distinct_from_observation_time():
    history, current, keys = schedule_pair()
    _, retriever, engine = engine_for((history,), current)
    snapshot = retriever.build(SCOPE, current=current, authority=keys)
    relation, date_claim = snapshot.combined.claims
    result = engine.infer(
        snapshot,
        current=current,
        authority=keys,
        validity=(period(relation, 1, 2), period(date_claim, 2, 3)),
    )
    assert not result.confirmed and not result.potential and result.rejected
    assert InferenceIssue.VALIDITY_CONFLICT in result.issues


def test_alias_is_detected_with_other_current_positive_claim_and_reused_source():
    history = typed_input(
        (("파랑모듈", "information_system"),),
        Fact(0, "color", literal("파랑색")),
    )
    current = typed_input(
        (("한울별칭", "information_system"),),
        Fact(0, "scheduled_for", literal("2049-03-15")),
    )
    keys = authority(
        SCOPE, assertion(history, "alias-key"), assertion(current, "alias-key", pending=True)
    )
    _, _, engine = engine_for((history,), current)
    result = engine.evaluate(SCOPE, authority=keys, current=current)
    item = next(item for item in result.confirmed if item.predicate == "color")
    assert item.novelty is InferenceNovelty.NEW_COMBINATION
    assert item.arguments[0].alias == "한울별칭"
    root = result.proof.nodes[item.proof_roots[0]]
    assert root.rule_id == "verified_reattribution"
    (claim,) = claims_for(result, root.node_id)
    assert claim.source.kind is EntityEvidenceKind.CONFIRMED
    assert any(result.proof.nodes[node].mention is not None for node in root.children)


def test_copy_without_verified_identifiers_never_creates_new_combination():
    descriptors = (("온기부서", "department"), ("바람시스템", "information_system"))
    facts = (Fact(0, "operates", 1), Fact(1, "scheduled_for", literal("2044-10-02")))
    history = typed_input(descriptors, *facts)
    current = typed_input(descriptors, *facts)
    _, _, engine = engine_for((history,), current)
    result = engine.evaluate(SCOPE, current=current)
    assert result.confirmed
    assert all(item.novelty is not InferenceNovelty.NEW_COMBINATION for item in result.confirmed)


def test_old_proof_uses_only_history_even_with_new_combined_support():
    history, current, keys = schedule_pair(
        additional=(Fact(1, "scheduled_for", literal("2044-10-02")),)
    )
    _, _, engine = engine_for(
        (history,), current, limits=InferenceLimits(max_proofs_per_conclusion=1)
    )
    result = engine.evaluate(SCOPE, current=current, authority=keys)
    (item,) = result.confirmed
    assert item.novelty is InferenceNovelty.HISTORY
    assert InferenceIssue.PROOF_LIMIT in result.issues
    old_proof = claims_for(result, item.history_roots[0])
    assert all(claim.source.kind is EntityEvidenceKind.CONFIRMED for claim in old_proof)
    combined_proof = claims_for(result, item.proof_roots[0])
    assert {claim.source.kind for claim in combined_proof} == set(EntityEvidenceKind)


def test_unresolved_matching_links_only_yield_potential():
    history, current, _ = schedule_pair()
    _, _, engine = engine_for((history,), current)
    result = engine.evaluate(SCOPE, current=current)
    assert not result.confirmed
    (item,) = result.potential
    assert item.novelty is InferenceNovelty.UNDETERMINED
    assert InferenceIssue.IDENTITY_UNRESOLVED in result.issues
    assert any(
        node.identity_link and node.identity_link.status is IdentityLinkStatus.UNRESOLVED
        for node in result.proof.nodes
    )


def test_new_authority_or_exposure_invalidates_previous_result():
    history, current, keys = schedule_pair()
    store, _, engine = engine_for((history,), current)
    result = engine.evaluate(SCOPE, current=current, authority=keys)
    withdrawn = keys.model_copy(update={"assertions": ()})
    assert not engine.is_current(result, current=current, authority=withdrawn)
    stale = engine.infer(result.snapshot, current=current, authority=withdrawn)
    assert stale.issues == (InferenceIssue.STALE_SNAPSHOT,)
    assert not stale.snapshot.history.claims and not stale.proof.nodes
    confirm(store, typed_input((("새로운문서", "document"),)))
    assert not engine.is_current(result, current=current, authority=keys)


def test_work_limit_retains_coverage_gap_and_cannot_certify_novelty():
    history, current, keys = schedule_pair()
    _, _, engine = engine_for((history,), current, limits=InferenceLimits(max_work_items=1))
    result = engine.evaluate(SCOPE, current=current, authority=keys)
    assert result.work_items == 1
    assert InferenceIssue.WORK_LIMIT in result.issues
    assert result.coverage is CoverageStatus.PARTIAL


def test_registry_rejects_recursive_and_unbound_rules():
    defs = (
        RuleVariable(name="a", entity_types=("department",)),
        RuleVariable(name="b", entity_types=("department",)),
    )
    fields = dict(
        rule_id="synthetic-rule",
        version="1",
        variables=defs,
        body=(RuleAtom(predicate="member_of", subject="a", object="b"),),
        head_predicate="member_of",
    )
    with pytest.raises(ValueError, match="head variables must occur"):
        InferenceRule(**fields, head_arguments=("a", "unbound"))
    with pytest.raises(ValueError, match="cannot serve"):
        RuleRegistry(version="1", rules=(InferenceRule(**fields, head_arguments=("a", "b")),))


def test_alias_requires_mention_and_bound_entity_types_to_agree():
    history = typed_input(
        (("단비부서", "department"), ("모래시설", "facility")), Fact(0, "operates", 1)
    )
    current = typed_input((("다른표기", "department"),))
    analysis = current.analysis.model_copy(
        update={
            "mentions": (current.analysis.mentions[0].model_copy(update={"entity_type": "person"}),)
        }
    )
    current = current.model_copy(update={"analysis": analysis})
    keys = authority(
        SCOPE, assertion(history, "office"), assertion(current, "office", pending=True)
    )
    _, _, engine = engine_for((history,), current)
    result = engine.evaluate(SCOPE, authority=keys, current=current)
    assert result.snapshot.combined.links[0].status is IdentityLinkStatus.MATCH
    assert not result.confirmed and not result.potential


def make_join_rule():
    return RuleRegistry(
        version="test",
        rules=(
            InferenceRule(
                rule_id="facility_schedule",
                version="1",
                variables=(
                    RuleVariable(name="office", entity_types=("department",)),
                    RuleVariable(name="root", entity_types=("information_system",)),
                    RuleVariable(name="dependency", entity_types=("information_system",)),
                    RuleVariable(name="date", literal_types=(LiteralDatatype.STRING,)),
                ),
                body=(
                    RuleAtom(predicate="operates", subject="office", object="root"),
                    RuleAtom(predicate="depends_on", subject="root", object="dependency"),
                    RuleAtom(predicate="scheduled_for", subject="dependency", object="date"),
                ),
                head_predicate="facility_schedule",
                head_arguments=("office", "date"),
            ),
        ),
    )


def test_multiple_unresolved_assumptions_cannot_close_an_excluded_identity_pair():
    history = typed_input(
        (("비눗방울부서", "department"), ("은유시스템", "information_system")),
        Fact(0, "operates", 1),
    )
    other = typed_input(
        (("은유시스템", "information_system"),), Fact(0, "scheduled_for", literal("2044-10-02"))
    )
    current = typed_input((("은유시스템", "information_system"),), Fact(0, "depends_on", 0))
    keys = authority(SCOPE, assertion(history, "target-1", 1), assertion(other, "target-2"))
    _, _, engine = engine_for((history, other), current, registry=make_join_rule())
    result = engine.evaluate(SCOPE, authority=keys, current=current)
    assert not result.confirmed and not result.potential
    assert InferenceIssue.IDENTITY_INCONSISTENT in result.issues


def test_different_variables_can_use_two_consistent_unresolved_links():
    history = typed_input(
        (("비눗방울부서", "department"), ("은유시스템", "information_system")),
        Fact(0, "operates", 1),
    )
    other = typed_input(
        (("마디시스템", "information_system"),), Fact(0, "scheduled_for", literal("2044-10-02"))
    )
    current = typed_input(
        (("은유시스템", "information_system"), ("마디시스템", "information_system")),
        Fact(0, "depends_on", 1),
    )
    _, _, engine = engine_for((history, other), current, registry=make_join_rule())
    result = engine.evaluate(SCOPE, current=current)
    (item,) = result.potential
    root = result.proof.nodes[item.proof_roots[0]]
    assert sum(result.proof.nodes[index].identity_link is not None for index in root.children) == 2


def test_disjunction_keeps_actual_arguments_and_explicit_alignment_per_alternative():
    descriptors = (("등불부서", "department"), ("달빛장치", "device"))
    facts = (Fact(0, "operates", 1), Fact(1, "scheduled_for", literal("2044-10-02")))
    history = typed_input(descriptors, *facts)
    current = typed_input(descriptors, *facts, prefix="두 번째 묶음")
    keys = authority(
        SCOPE,
        assertion(history, "office"),
        assertion(history, "device", 1),
        assertion(current, "office", pending=True),
        assertion(current, "device", 1, pending=True),
    )
    _, _, engine = engine_for((history,), current)
    result = engine.evaluate(SCOPE, authority=keys, current=current)
    (item,) = result.confirmed
    assert item.novelty is InferenceNovelty.BOTH
    assert len(item.proof_roots) == 4
    assert any(item.proof_alignment)
    for root_id, links in zip(item.proof_roots, item.proof_alignment, strict=True):
        root = result.proof.nodes[root_id]
        claims = claims_for(result, root_id)
        original_refs = {ref for claim in claims for ref in (claim.subject, claim.object_entity)}
        assert all(arg.entity is None or arg.entity in original_refs for arg in root.arguments)
        if root.arguments != item.arguments:
            assert links
        for link_id in links:
            assert result.proof.nodes[link_id].identity_role == "alignment"
            assert result.proof.nodes[link_id].identity_link.status is IdentityLinkStatus.MATCH
    assert all(
        leaf.source.kind is EntityEvidenceKind.CONFIRMED
        for leaf in claims_for(result, item.history_roots[0])
    )
    assert all(
        leaf.source.kind is EntityEvidenceKind.PENDING
        for leaf in claims_for(result, item.current_roots[0])
    )


def literal_join_registry():
    return RuleRegistry(
        version="test",
        rules=(
            InferenceRule(
                rule_id="shared-label",
                version="1",
                variables=(
                    RuleVariable(name="source", entity_types=("department",)),
                    RuleVariable(name="target", entity_types=("department",)),
                    RuleVariable(name="key", literal_types=(LiteralDatatype.STRING,)),
                ),
                body=(
                    RuleAtom(predicate="support_key", subject="source", object="key"),
                    RuleAtom(predicate="active_key", subject="target", object="key"),
                ),
                head_predicate="alignment",
                head_arguments=("target", "key"),
            ),
        ),
    )


@pytest.mark.parametrize(("noise", "verify"), [(0, False), (34, True)])
def test_uncertain_combined_identity_blocks_false_novelty_of_existing_claim(noise, verify):
    filler = (("주변부서", "department"),) * noise
    history = typed_input(
        (("출처부서", "department"), ("신호부서", "department"), *filler),
        Fact(0, "support_key", literal("temporary-key")),
        Fact(1, "alignment", literal("temporary-key")),
    )
    current = typed_input(
        (("신호부서", "department"), *filler),
        Fact(0, "active_key", literal("temporary-key")),
    )
    keys = (
        authority(SCOPE, assertion(history, "dst", 1), assertion(current, "dst", pending=True))
        if verify
        else None
    )
    _, _, engine = engine_for((history,), current, registry=literal_join_registry())
    result = engine.evaluate(SCOPE, authority=keys, current=current)
    assert (
        result.snapshot.history.coverage
        is result.snapshot.current.coverage
        is CoverageStatus.COMPLETE
    )
    (item,) = result.confirmed
    assert item.novelty is InferenceNovelty.UNDETERMINED
    if verify:
        assert IdentityIssue.CANDIDATE_LIMIT in result.identity_issues
    else:
        assert IdentityIssue.UNRESOLVED_CANDIDATES in result.identity_issues


def without_names(attempt):
    analysis = attempt.analysis.model_copy(
        update={
            "mentions": (),
            "entities": tuple(
                entity.model_copy(update={"mention_ids": ()})
                for entity in attempt.analysis.entities
            ),
        }
    )
    return attempt.model_copy(update={"analysis": analysis})


def test_repeated_citation_with_changed_wrapper_is_not_positive_new_contribution():
    history = without_names(
        typed_input(
            (("발걸음부서", "department"), ("새봄시스템", "information_system")),
            Fact(0, "operates", 1),
        )
    )
    descriptors = (("새봄시스템", "information_system"),)
    claim = Fact(0, "scheduled_for", literal("2044-10-02"))
    old = without_names(typed_input(descriptors, claim, prefix="기존 서식"))
    current = without_names(typed_input(descriptors, claim, prefix="변경 서식"))
    keys = authority(SCOPE, assertion(history, "dst", 1), assertion(current, "dst", pending=True))
    _, _, engine = engine_for((history, old), current)
    result = engine.evaluate(SCOPE, authority=keys, current=current)
    assert not result.snapshot.combined.claims[-1].novel_current
    (item,) = result.confirmed
    assert item.novelty is InferenceNovelty.UNDETERMINED


def distinct_registry():
    base = literal_join_registry().rules[0]
    rule = base.model_copy(update={"distinct_entities": (("source", "target"),)})
    return RuleRegistry(version="with-distinction", rules=(rule,))


@pytest.mark.parametrize("same_entity", [False, True])
def test_distinct_condition_uses_distinct_verified_local_entities(same_entity):
    current = typed_input(
        (("해안부서", "department"), ("들꽃부서", "department")),
        Fact(0, "support_key", literal("fictional-id")),
        Fact(0 if same_entity else 1, "active_key", literal("fictional-id")),
    )
    _, _, engine = engine_for((), current, registry=distinct_registry())
    result = engine.evaluate(SCOPE, current=current)
    assert not result.potential
    if same_entity:
        assert not result.confirmed
    else:
        (item,) = result.confirmed
        root = result.proof.nodes[item.proof_roots[0]]
        assert root.distinct_entities[0][0].entity_id != root.distinct_entities[0][1].entity_id


@pytest.mark.parametrize("anchor", [False, True])
def test_cross_input_distinct_condition_requires_explicit_no_match(anchor):
    history = typed_input(
        (("잔물결부서", "department"),), Fact(0, "support_key", literal("fictional-id"))
    )
    current = typed_input(
        (("잔물결부서" if anchor else "해오름부서", "department"),),
        Fact(0, "active_key", literal("fictional-id")),
    )
    keys = (
        authority(
            SCOPE, assertion(history, "target-1"), assertion(current, "target-2", pending=True)
        )
        if anchor
        else None
    )
    _, _, engine = engine_for((history,), current, registry=distinct_registry())
    result = engine.evaluate(SCOPE, authority=keys, current=current)
    if anchor:
        (item,) = result.confirmed
        assert not result.potential
        root = result.proof.nodes[item.proof_roots[0]]
        (evidence,) = [
            result.proof.nodes[child]
            for child in root.children
            if result.proof.nodes[child].identity_role == "distinctness"
        ]
        assert evidence.identity_link.status is IdentityLinkStatus.NO_MATCH
    else:
        assert not result.confirmed and result.potential
        assert InferenceIssue.DISTINCTNESS_UNVERIFIED in result.issues
