from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from security_engine.core.models import (
    AnalysisIssueCode,
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    CoverageIssue,
    CoverageStatus,
    CrossInputEntityReference,
    Entity,
    EntityEvidenceKind,
    EntityMention,
    EntityReference,
    ExposureEvent,
    ExposureState,
    IdentifierNamespace,
    IdentityAuthoritySnapshot,
    IdentityInvalidationReason,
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
    CandidateKind,
    GraphIssue,
    GraphLimits,
    KnowledgeGraphRetriever,
)
from security_engine.engines.aggregation._graph_search import SearchIndex
from security_engine.storage import InMemoryEvidenceStore

_TIME = datetime(2026, 1, 12, tzinfo=UTC)
_NAMESPACE = IdentifierNamespace(issuer="synthetic-registry", namespace="fixture-id")


@dataclass(frozen=True)
class Fact:
    subject: int
    predicate: str
    object: int | LiteralValue
    polarity: StatementPolarity = StatementPolarity.POSITIVE
    certainty: StatementCertainty = StatementCertainty.CERTAIN
    hypothetical: bool = False


def literal(value: str | int | bool) -> LiteralValue:
    datatype = {
        str: LiteralDatatype.STRING,
        int: LiteralDatatype.INTEGER,
        bool: LiteralDatatype.BOOLEAN,
    }[type(value)]
    return LiteralValue(datatype=datatype, value=value)


def make_input(
    scope,
    names,
    *facts,
    prefix="",
    status=AnalysisStatus.SUCCESS,
):
    input_id = uuid4()
    text = prefix + "\n"
    mentions = []
    entities = []
    for names_for_entity in names:
        linked = []
        for surface in names_for_entity.split("|"):
            start = len(text)
            text += surface + "\n"
            mention = EntityMention(
                mention_id=uuid4(),
                entity_type="synthetic_asset",
                source_span=SourceSpan(input_id=input_id, start=start, end=len(text) - 1),
            )
            mentions.append(mention)
            linked.append(mention.mention_id)
        entities.append(
            Entity(entity_id=uuid4(), entity_type="synthetic_asset", mention_ids=tuple(linked))
        )
    statements = []
    for fact in facts:
        subject_name = names[fact.subject].split("|")[0]
        if isinstance(fact.object, int):
            target = EntityReference(entity_id=entities[fact.object].entity_id)
            display = names[fact.object].split("|")[0]
        else:
            target = fact.object
            display = repr(target.value)
        start = len(text)
        text += (
            f"{subject_name} {fact.predicate} {display} "
            f"[{fact.polarity} {fact.certainty} {fact.hypothetical}]."
        )
        statements.append(
            Statement(
                statement_id=uuid4(),
                subject=EntityReference(entity_id=entities[fact.subject].entity_id),
                predicate=fact.predicate,
                object=target,
                polarity=fact.polarity,
                certainty=fact.certainty,
                is_hypothetical=fact.hypothetical,
                origin=StatementOrigin.EXTRACTED,
                source_spans=(SourceSpan(input_id=input_id, start=start, end=len(text)),),
            )
        )
        text += "\n"
    data = InputData(
        input_id=input_id,
        context=InputContext(
            request_id=uuid4(),
            direction=InputDirection.INPUT,
            organization_id=scope.organization_id,
            principal_id=scope.principal_id,
            session_id=scope.session_id,
            destination_id="synthetic-route",
        ),
        text=text,
    )
    analysis = AnalysisResult(
        input=data,
        metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic"),
        status=status,
        issues=() if status is AnalysisStatus.SUCCESS else (AnalysisIssueCode.INCOMPLETE,),
        mentions=tuple(mentions),
        entities=tuple(entities),
        statements=tuple(statements),
    )
    return PendingExposure(
        scope=scope,
        operation_id=uuid4(),
        event_id=uuid4(),
        observed_at=_TIME,
        input=data,
        analysis=analysis,
    )


def confirm(store, pending):
    store.stage(pending)
    token = store.snapshot(pending.scope).token
    assert token is not None
    reservation = store.reserve(pending.scope, pending.operation_id, token)
    store.record(
        ExposureEvent(
            scope=pending.scope,
            operation_id=pending.operation_id,
            event_id=uuid4(),
            observed_at=_TIME,
            state=ExposureState.SENT_CONFIRMED,
            actual_scope=pending.scope,
            actual_input=pending.input,
            actual_analysis=pending.analysis,
        ),
        reservation,
    )


def _block(store, pending):
    store.record(
        ExposureEvent(
            scope=pending.scope,
            operation_id=pending.operation_id,
            event_id=uuid4(),
            observed_at=_TIME,
            state=ExposureState.BLOCKED,
        )
    )


def assertion(attempt, value, index=0, *, pending=False, namespace=_NAMESPACE.namespace):
    return VerifiedIdentifier(
        assertion_id=uuid4(),
        entity=CrossInputEntityReference(
            scope=attempt.scope,
            operation_id=attempt.operation_id,
            input_id=attempt.input.input_id,
            analysis_id=attempt.analysis.metadata.analysis_id,
            entity_id=attempt.analysis.entities[index].entity_id,
            kind=EntityEvidenceKind.PENDING if pending else EntityEvidenceKind.CONFIRMED,
        ),
        issuer=_NAMESPACE.issuer,
        namespace=namespace,
        value=value,
    )


def authority(scope, *assertions):
    namespaces = tuple(
        dict.fromkeys(
            IdentifierNamespace(issuer=item.issuer, namespace=item.namespace) for item in assertions
        )
    )
    return IdentityAuthoritySnapshot(
        scope=scope,
        revision=uuid4(),
        namespaces=namespaces,
        assertions=assertions,
    )


@pytest.fixture
def scope():
    return ScopeKey(
        organization_id="synthetic-org",
        principal_id="synthetic-principal",
        session_id="synthetic-session",
        recipient_scope_id="synthetic-recipient",
    )


@pytest.fixture
def store():
    return InMemoryEvidenceStore(initial_history_known_empty=True)


def labels(candidates):
    return {frozenset(claim.statement.predicate for claim in item.claims) for item in candidates}


def _matched_pair(scope, store):
    historical = make_input(scope, ("history-alias", "history-target"), Fact(0, "uses", 1))
    current = make_input(scope, ("current-alias",), Fact(0, "classification", literal("fictional")))
    keys = authority(scope, assertion(historical, "node"), assertion(current, "node", pending=True))
    confirm(store, historical)
    store.stage(current)
    return historical, current, keys


def test_uses_both_ends_of_current_relation_and_independent_graph_views(scope, store):
    left = make_input(scope, ("legacy-left",), Fact(0, "has_alias", literal("L")))
    right = make_input(scope, ("legacy-right",), Fact(0, "has_rank", literal(24)))
    current = make_input(scope, ("new-left", "new-right"), Fact(0, "hosts", 1))
    keys = authority(
        scope,
        assertion(left, "left"),
        assertion(right, "right"),
        assertion(current, "left", pending=True),
        assertion(current, "right", 1, pending=True),
    )
    for attempt in (left, right):
        confirm(store, attempt)
    store.stage(current)
    before = store.snapshot(scope)

    outcome = KnowledgeGraphRetriever(store).evaluate(scope, authority=keys, current=current)
    graph = outcome.snapshot
    assert graph.token == before.token
    assert outcome.coverage is CoverageStatus.COMPLETE
    assert store.snapshot(scope) == before
    assert graph.history.links == graph.current.links == ()
    assert len(graph.combined.links) == 2
    assert graph.history.entities[0].canonical_id != graph.combined.entities[0].canonical_id
    assert graph.current.entities[0].canonical_id != graph.combined.entities[0].canonical_id
    assert graph.combined.entities[2].canonical_id == graph.combined.entities[0].canonical_id
    assert {item.source.kind for item in graph.current.claims} == {EntityEvidenceKind.PENDING}
    assert all(not item.novel_current for item in graph.current.claims)
    assert labels(outcome.confirmed) == {
        frozenset(("has_alias", "hosts")),
        frozenset(("hosts", "has_rank")),
        frozenset(("has_alias", "hosts", "has_rank")),
    }
    assert len(outcome.confirmed) == 3
    assert not outcome.potential

    route = next(item for item in outcome.confirmed if len(item.claims) == 3)
    assert route.kind is CandidateKind.CLAIM_PATH
    assert route.claims[1].statement == current.analysis.statements[0]
    assert len(route.identity_links) == 2
    assert all(link.status is IdentityLinkStatus.MATCH for link in route.identity_links)
    assert route.reversed_claims in ((True, False, False), (True, True, False))
    for claim in (route.claims[0], route.claims[-1]):
        evidence = store.resolve(scope, claim.evidence_reference, graph.token)
        assert evidence.statement == claim.statement
        assert evidence.input.input_id == claim.subject.input_id
        assert evidence.input.text[claim.statement.source_spans[0].start :]
    assert "legacy-left" not in repr(graph)
    assert "legacy-left" not in repr(route)
    bounded = KnowledgeGraphRetriever(store, limits=GraphLimits(max_candidates=1)).evaluate(
        scope, authority=keys, current=current
    )
    assert len(bounded.confirmed) == 1
    assert bounded.coverage is CoverageStatus.PARTIAL
    assert GraphIssue.CANDIDATE_LIMIT in bounded.issues


def test_unresolved_bridge_preserves_confirmed_bracket_proof(scope, store):
    bridge = make_input(scope, ("intermediate-name",))
    historical = make_input(scope, ("historic-alias",), Fact(0, "relates", literal("A")))
    current = make_input(scope, ("intermediate-name",), Fact(0, "latest", literal("B")))
    keys = authority(scope, assertion(bridge, "same"), assertion(historical, "same"))
    confirm(store, bridge)
    confirm(store, historical)
    store.stage(current)
    outcome = KnowledgeGraphRetriever(store).evaluate(scope, authority=keys, current=current)
    assert not outcome.confirmed
    (candidate,) = outcome.potential
    assert {link.status for link in candidate.identity_links} == {
        IdentityLinkStatus.MATCH,
        IdentityLinkStatus.UNRESOLVED,
    }
    assert len(candidate.identity_links) == 2
    unresolved = next(
        item for item in candidate.identity_links if item.status is IdentityLinkStatus.UNRESOLVED
    )
    assert unresolved.support
    assert {unresolved.left.input_id, unresolved.right.input_id} == {
        bridge.input.input_id,
        current.input.input_id,
    }
    assert outcome.coverage is CoverageStatus.PARTIAL


@pytest.mark.parametrize("with_current_claim", (True, False))
def test_unresolved_path_cannot_bypass_known_separate_canonical_groups(
    scope, store, with_current_claim
):
    left_alias = make_input(scope, ("shared-alias",), Fact(0, "has_role", literal("L")))
    left_claim = make_input(scope, ("endpoint-name",), Fact(0, "has_code", literal("CODE")))
    right_alias = make_input(scope, ("shared-alias",), prefix="other observed source")
    if with_current_claim:
        current = make_input(scope, ("endpoint-name",), Fact(0, "has_size", literal(9)))
    else:
        current = make_input(scope, ("endpoint-name|shared-alias",))
    keys = authority(
        scope,
        assertion(left_alias, "left", namespace="left-group"),
        assertion(left_claim, "left", namespace="left-group"),
        assertion(left_claim, "id1", namespace="separating-domain"),
        assertion(right_alias, "right", namespace="right-group"),
        assertion(current, "right", pending=True, namespace="right-group"),
        assertion(current, "id2", pending=True, namespace="separating-domain"),
    )
    for historical in (left_alias, left_claim, right_alias):
        confirm(store, historical)
    store.stage(current)
    outcome = KnowledgeGraphRetriever(store).evaluate(scope, authority=keys, current=current)
    assert (
        sum(link.status is IdentityLinkStatus.MATCH for link in outcome.snapshot.combined.links)
        == 2
    )
    assert any(
        link.status is IdentityLinkStatus.UNRESOLVED for link in outcome.snapshot.combined.links
    )
    assert not outcome.confirmed and not outcome.potential


def test_unresolved_links_do_not_chain(scope, store):
    bridge = make_input(scope, ("weak-one|weak-two",))
    historical = make_input(scope, ("weak-two",), Fact(0, "relates", literal("A")))
    current = make_input(scope, ("weak-one",), Fact(0, "latest", literal("B")))
    confirm(store, bridge)
    confirm(store, historical)
    store.stage(current)
    outcome = KnowledgeGraphRetriever(store).evaluate(scope, current=current)
    assert len(outcome.snapshot.combined.links) == 2
    assert not outcome.confirmed and not outcome.potential


def test_rejected_link_is_not_in_graph(scope, store):
    left = make_input(scope, ("homonym",), Fact(0, "relates", literal("A")))
    current = make_input(scope, ("homonym",), Fact(0, "latest", literal("B")))
    keys = authority(scope, assertion(left, "old"), assertion(current, "new", pending=True))
    confirm(store, left)
    store.stage(current)
    outcome = KnowledgeGraphRetriever(store).evaluate(scope, authority=keys, current=current)
    assert not outcome.snapshot.combined.links
    assert not outcome.confirmed and not outcome.potential


def test_partial_evidence_and_archived_modalities(scope, store):
    historical = make_input(
        scope,
        ("source", "target"),
        Fact(0, "yes", 1),
        Fact(0, "no", 1, polarity=StatementPolarity.NEGATIVE),
        Fact(0, "maybe", 1, certainty=StatementCertainty.UNCERTAIN),
        Fact(0, "if", 1, hypothetical=True),
        status=AnalysisStatus.PARTIAL,
    )
    current = make_input(scope, ("source",), Fact(0, "latest", literal("B")))
    confirm(store, historical)
    store.stage(current)
    outcome = KnowledgeGraphRetriever(store).evaluate(scope, current=current)
    assert len(outcome.snapshot.history.claims) == 4
    assert labels(outcome.potential) == {frozenset(("yes", "latest"))}
    assert outcome.coverage is CoverageStatus.PARTIAL
    assert CoverageIssue.ANALYSIS_PARTIAL in outcome.coverage_issues
    assert not outcome.snapshot.current.coverage_issues


def test_value_join_preserves_predicate_and_type_without_merging_subjects(scope, store):
    history = make_input(
        scope, ("history",), Fact(0, "has_flag", literal(1)), Fact(0, "has_tag", literal("tag"))
    )
    current = make_input(
        scope,
        ("current",),
        Fact(0, "has_flag", literal(True)),
        Fact(0, "has_label", literal("tag")),
        Fact(0, "has_tag", literal("tag")),
    )
    confirm(store, history)
    store.stage(current)
    outcome = KnowledgeGraphRetriever(store).evaluate(scope, current=current)
    (candidate,) = outcome.confirmed
    assert candidate.kind is CandidateKind.VALUE_JOIN
    assert [item.statement.predicate for item in candidate.claims] == ["has_tag", "has_tag"]
    assert candidate.claims[0].subject_canonical_id != candidate.claims[1].subject_canonical_id
    assert not candidate.identity_links


def test_direct_identity_can_reattribute_history_to_current_entity_without_claims(scope, store):
    historical = make_input(scope, ("old", "target"), Fact(0, "has_target", 1))
    current = make_input(scope, ("new",))
    keys = authority(scope, assertion(historical, "same"), assertion(current, "same", pending=True))
    confirm(store, historical)
    store.stage(current)
    outcome = KnowledgeGraphRetriever(store).evaluate(scope, authority=keys, current=current)
    (candidate,) = outcome.confirmed
    assert candidate.kind is CandidateKind.REATTRIBUTION
    assert candidate.current_entity == outcome.snapshot.current.entities[0].reference
    assert len(candidate.claims) == len(candidate.identity_links) == 1


def test_path_removes_cycles_and_reversed_duplicates(scope, store):
    historical = make_input(
        scope,
        ("old", "target"),
        Fact(0, "out", 1),
        Fact(1, "back", 0),
        Fact(0, "self_loop", 0),
    )
    current = make_input(scope, ("new",), Fact(0, "new_attribute", literal("new")))
    keys = authority(scope, assertion(historical, "one"), assertion(current, "one", pending=True))
    confirm(store, historical)
    store.stage(current)
    outcome = KnowledgeGraphRetriever(store).evaluate(scope, authority=keys, current=current)
    assert len(outcome.confirmed) == 2
    assert labels(outcome.confirmed) == {
        frozenset(("new_attribute", "out")),
        frozenset(("new_attribute", "back")),
    }
    assert GraphIssue.DEPTH_LIMIT not in outcome.issues


@pytest.mark.parametrize("replay", ["fresh_ids", "reanalysis", "shifted_quote", "semantic_alias"])
def test_copied_current_evidence_is_retained_without_delta_candidate(scope, store, replay):
    first = Fact(0, "has_code", literal("TRACE"))
    other = Fact(0, "has_size", literal(126))
    history = make_input(scope, ("old-name",), first, other, prefix="original context")
    if replay == "reanalysis":
        current = history.model_copy(
            update={
                "event_id": uuid4(),
                "operation_id": uuid4(),
                "analysis": history.analysis.model_copy(
                    update={"metadata": AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic")}
                ),
            }
        )
    elif replay == "fresh_ids":
        current = make_input(scope, ("old-name",), first, other, prefix="original context")
    elif replay == "shifted_quote":
        current = make_input(scope, ("old-name",), first, prefix="different surrounding text")
    else:
        current = make_input(scope, ("verified-alias",), first, prefix="different wording")
    keys = authority(scope, assertion(history, "one"), assertion(current, "one", pending=True))
    confirm(store, history)
    store.stage(current)
    outcome = KnowledgeGraphRetriever(store).evaluate(scope, authority=keys, current=current)
    assert outcome.snapshot.current.claims
    assert not any(item.novel_current for item in outcome.snapshot.combined.claims)
    assert not outcome.confirmed and not outcome.potential


def test_duplicated_historical_exposures_keep_all_receipts_and_single_combination(scope, store):
    original = make_input(scope, ("historical",), Fact(0, "has_code", literal("TRACE")))
    replay = make_input(scope, ("historical",), Fact(0, "has_code", literal("TRACE")))
    current = make_input(scope, ("new-alias",), Fact(0, "has_size", literal(126)))
    keys = authority(
        scope,
        assertion(original, "one"),
        assertion(replay, "one"),
        assertion(current, "one", pending=True),
    )
    confirm(store, original)
    confirm(store, replay)
    store.stage(current)
    outcome = KnowledgeGraphRetriever(store).evaluate(scope, authority=keys, current=current)
    (candidate,) = outcome.confirmed
    assert not outcome.potential
    assert len(candidate.claims) == 2
    assert {claim.source.operation_id for claim in outcome.snapshot.history.claims} == {
        original.operation_id,
        replay.operation_id,
    }


def test_distinct_identity_hypotheses_survive_identical_quotes(scope, store):
    claim = Fact(0, "has_code", literal("TRACE"))
    left = make_input(scope, ("shared-name",), claim, prefix="left surrounding context")
    right = make_input(scope, ("shared-name",), claim, prefix="right surrounding context")
    current = make_input(scope, ("shared-name",), Fact(0, "has_size", literal(126)))
    keys = authority(scope, assertion(left, "left"), assertion(right, "right"))
    confirm(store, left)
    confirm(store, right)
    store.stage(current)
    outcome = KnowledgeGraphRetriever(store).evaluate(scope, authority=keys, current=current)
    assert not outcome.confirmed
    assert len(outcome.potential) == 2
    assert {
        claim.source.input_id
        for path in outcome.potential
        for claim in path.claims
        if claim.source.kind is EntityEvidenceKind.CONFIRMED
    } == {left.input.input_id, right.input.input_id}


def test_distinct_local_subjects_can_support_two_premises_with_same_quote(scope, store):
    history = make_input(
        scope,
        ("homonym", "homonym"),
        Fact(0, "has_code", literal("TRACE")),
        Fact(1, "has_code", literal("TRACE")),
    )
    current = make_input(scope, ("registry-left", "registry-right"), Fact(0, "links_to", 1))
    keys = authority(
        scope,
        assertion(history, "left"),
        assertion(history, "right", 1),
        assertion(current, "left", pending=True),
        assertion(current, "right", 1, pending=True),
    )
    confirm(store, history)
    store.stage(current)
    outcome = KnowledgeGraphRetriever(store).evaluate(scope, authority=keys, current=current)
    assert len(outcome.confirmed) == 3
    triple = next(path for path in outcome.confirmed if len(path.claims) == 3)
    endpoints = [triple.claims[0].subject, triple.claims[-1].subject]
    assert endpoints[0].input_id == endpoints[1].input_id == history.input.input_id
    assert endpoints[0].entity_id != endpoints[1].entity_id


def test_same_quote_with_excluded_identity_still_joins_typed_values(scope, store):
    claim = Fact(0, "has_code", literal("TRACE"))
    history = make_input(scope, ("homonym",), claim, prefix="left context")
    current = make_input(scope, ("homonym",), claim, prefix="right context")
    keys = authority(scope, assertion(history, "left"), assertion(current, "right", pending=True))
    confirm(store, history)
    store.stage(current)
    outcome = KnowledgeGraphRetriever(store).evaluate(scope, authority=keys, current=current)
    assert outcome.snapshot.combined.links == ()
    assert not outcome.potential
    (candidate,) = outcome.confirmed
    assert candidate.kind is CandidateKind.VALUE_JOIN
    assert not candidate.identity_links


def test_graph_does_not_compare_other_recipient_or_unstaged_candidate(scope, store):
    other_scope = scope.model_copy(update={"recipient_scope_id": "synthetic-other-recipient"})
    historical = make_input(other_scope, ("same",), Fact(0, "has_flag", literal("flag")))
    current = make_input(scope, ("same",), Fact(0, "has_flag", literal("flag")))
    confirm(store, historical)
    retriever = KnowledgeGraphRetriever(store)
    unavailable = retriever.evaluate(scope, current=current)
    assert unavailable.coverage is CoverageStatus.FAILED
    assert GraphIssue.PENDING_UNAVAILABLE in unavailable.issues
    assert unavailable.snapshot.current is None
    store.stage(current)
    isolated = retriever.evaluate(scope, current=current)
    assert not isolated.snapshot.history.sources
    assert not isolated.confirmed and not isolated.potential


def test_limit_flags_only_when_work_or_candidate_is_omitted(scope, store):
    _, current, keys = _matched_pair(scope, store)
    one = KnowledgeGraphRetriever(store, limits=GraphLimits(max_candidates=1)).evaluate(
        scope, authority=keys, current=current
    )
    assert len(one.confirmed) == 1 and GraphIssue.CANDIDATE_LIMIT not in one.issues
    duplicate_limit = KnowledgeGraphRetriever(
        store, limits=GraphLimits(max_work_items=one.work_items)
    ).evaluate(scope, authority=keys, current=current)
    assert GraphIssue.WORK_LIMIT not in duplicate_limit.issues
    limited = KnowledgeGraphRetriever(store, limits=GraphLimits(max_work_items=1)).evaluate(
        scope, authority=keys, current=current
    )
    assert limited.work_items == 1
    assert limited.coverage is CoverageStatus.PARTIAL
    assert GraphIssue.WORK_LIMIT in limited.issues
    assert not limited.confirmed


def test_depth_limits_and_projection_limits_are_visible(scope, store):
    _, current, keys = _matched_pair(scope, store)
    depth = KnowledgeGraphRetriever(store, limits=GraphLimits(max_depth=0)).evaluate(
        scope, authority=keys, current=current
    )
    assert not depth.confirmed
    assert depth.coverage is CoverageStatus.PARTIAL
    assert depth.issues == (GraphIssue.DEPTH_LIMIT,)
    size = KnowledgeGraphRetriever(store, limits=GraphLimits(max_projection_items=1)).evaluate(
        scope, authority=keys, current=current
    )
    assert size.coverage is CoverageStatus.FAILED
    assert size.issues == (GraphIssue.PROJECTION_LIMIT,)
    assert size.snapshot.combined is None


def test_authority_change_withdraws_links_and_rejects_forged_graph(scope, store):
    _, current, keys = _matched_pair(scope, store)
    retriever = KnowledgeGraphRetriever(store)
    graph = retriever.build(scope, authority=keys, current=current)
    assert retriever.is_current(graph, authority=keys, current=current)
    assert not retriever.is_current(graph.model_copy(), authority=keys, current=current)
    assert not KnowledgeGraphRetriever(store).is_current(graph, authority=keys, current=current)
    revoked = keys.model_copy(update={"assertions": keys.assertions[:-1]})
    outdated = retriever.retrieve(graph, authority=revoked, current=current)
    assert outdated.coverage is CoverageStatus.FAILED
    assert outdated.issues == (GraphIssue.STALE_SNAPSHOT,)
    assert outdated.snapshot.combined is None and not outdated.confirmed
    review = retriever.revalidate(graph, authority=revoked, current=current)
    assert IdentityInvalidationReason.AUTHORITY_CHANGED in review.invalidated_by
    assert IdentityInvalidationReason.SUPPORT_NO_LONGER_CONFIRMED in review.invalidated_by
    assert len(review.withdrawn_preview) == 1
    assert not retriever.retrieve(review.snapshot, authority=revoked, current=current).confirmed


def test_same_token_pending_block_and_later_history_change_invalidate(scope, store):
    _, current, keys = _matched_pair(scope, store)
    retriever = KnowledgeGraphRetriever(store)
    graph = retriever.build(scope, authority=keys, current=current)
    _block(store, current)
    assert store.snapshot(scope).token == graph.token
    assert not retriever.is_current(graph, authority=keys, current=current)
    assert not retriever.retrieve(graph, authority=keys, current=current).confirmed
    review = retriever.revalidate(graph, authority=keys, current=current)
    assert IdentityInvalidationReason.PENDING_CHANGED in review.invalidated_by
    assert review.snapshot.history.claims
    assert review.snapshot.combined is None
    assert len(review.withdrawn_preview) == 1
    store.mark_history_lost(scope)
    outdated = retriever.retrieve(review.snapshot, authority=keys, current=current)
    assert outdated.issues == (GraphIssue.STALE_SNAPSHOT,)
    assert not outdated.snapshot.history.claims


def test_history_change_during_search_discards_all_candidates(scope, store, monkeypatch):
    _, current, keys = _matched_pair(scope, store)
    retriever = KnowledgeGraphRetriever(store)
    graph = retriever.build(scope, authority=keys, current=current)
    search = SearchIndex.search

    def racing(self, limits):
        found = search(self, limits)
        assert found.confirmed
        store.mark_history_lost(scope)
        return found

    monkeypatch.setattr(SearchIndex, "search", racing)
    outcome = retriever.retrieve(graph, authority=keys, current=current)
    assert not outcome.confirmed and not outcome.potential
    assert outcome.coverage is CoverageStatus.FAILED
    assert GraphIssue.STALE_SNAPSHOT in outcome.issues
    assert outcome.work_items > 0
