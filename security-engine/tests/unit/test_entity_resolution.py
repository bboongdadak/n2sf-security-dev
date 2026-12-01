from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from security_engine.core.models import (
    AnalysisIssueCode,
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    CanonicalEntity,
    CoverageIssue,
    CoverageStatus,
    CrossInputEntityReference,
    Entity,
    EntityEvidenceKind,
    EntityMention,
    EntityReference,
    EntityResolutionResult,
    EvidenceReference,
    EvidenceStoreLimits,
    ExposureEvent,
    ExposureState,
    Identifier,
    IdentifierAssertionReference,
    IdentifierNamespace,
    IdentityAuthoritySnapshot,
    IdentityInvalidationReason,
    IdentityIssue,
    IdentityLink,
    IdentityLinkStatus,
    IdentityReason,
    IdentitySupport,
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
from security_engine.storage.evidence import EvidenceStoreError, InMemoryEvidenceStore

_OBSERVED = datetime(2026, 1, 12, tzinfo=UTC)


@pytest.fixture
def scope():
    return ScopeKey(
        organization_id="synthetic-tenant",
        principal_id="synthetic-caller",
        session_id="synthetic-session",
        recipient_scope_id="synthetic-receiver",
    )


@pytest.fixture
def store():
    return InMemoryEvidenceStore(initial_history_known_empty=True)


def exposure(
    scope,
    *names,
    entity_type="person",
    raw_ids=(),
    status=AnalysisStatus.SUCCESS,
    relation=None,
):
    text = " / ".join(names)
    if relation is not None:
        target, polarity, certainty, hypothetical = relation
        text += f" {'uses' if polarity is StatementPolarity.POSITIVE else 'does not use'} {target}"
    source = InputData(
        input_id=uuid4(),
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

    def mention(name, kind, start=0):
        offset = text.index(name, start)
        return EntityMention(
            mention_id=uuid4(),
            entity_type=kind,
            source_span=SourceSpan(input_id=source.input_id, start=offset, end=offset + len(name)),
        )

    mentions = [mention(name, entity_type) for name in names]
    entity = Entity(
        entity_id=uuid4(),
        entity_type=entity_type,
        mention_ids=tuple(item.mention_id for item in mentions),
        identifiers=raw_ids,
    )
    entities = [entity]
    statements = []
    if relation is not None:
        neighbor = mention(target, "information_system", len(names[0]))
        mentions.append(neighbor)
        system = Entity(
            entity_id=uuid4(), entity_type="information_system", mention_ids=(neighbor.mention_id,)
        )
        entities.append(system)
        statements.append(
            Statement(
                statement_id=uuid4(),
                subject=EntityReference(entity_id=entity.entity_id),
                predicate="uses",
                object=EntityReference(entity_id=system.entity_id),
                polarity=polarity,
                certainty=certainty,
                origin=StatementOrigin.EXTRACTED,
                is_hypothetical=hypothetical,
                source_spans=(SourceSpan(input_id=source.input_id, start=0, end=len(text)),),
            )
        )
    if status is AnalysisStatus.FAILED:
        mentions, entities, statements = [], [], []
    analysis = AnalysisResult(
        input=source,
        metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic"),
        status=status,
        issues=() if status is AnalysisStatus.SUCCESS else (AnalysisIssueCode.INCOMPLETE,),
        mentions=tuple(mentions),
        entities=tuple(entities),
        statements=tuple(statements),
    )
    return PendingExposure(
        event_id=uuid4(),
        operation_id=uuid4(),
        scope=scope,
        observed_at=_OBSERVED,
        input=source,
        analysis=analysis,
    )


def ref(attempt, index=0, *, kind=EntityEvidenceKind.CONFIRMED):
    return CrossInputEntityReference(
        scope=attempt.scope,
        operation_id=attempt.operation_id,
        input_id=attempt.input.input_id,
        analysis_id=attempt.analysis.metadata.analysis_id,
        entity_id=attempt.analysis.entities[index].entity_id,
        kind=kind,
    )


def attest(attempt, value, *, issuer="synthetic-registry", namespace="asset", **kwargs):
    return VerifiedIdentifier(
        assertion_id=uuid4(),
        entity=ref(attempt, **kwargs),
        issuer=issuer,
        namespace=namespace,
        value=value,
    )


def authority(scope, *assertions, revision=None):
    namespaces = tuple(
        dict.fromkeys(
            IdentifierNamespace(issuer=item.issuer, namespace=item.namespace) for item in assertions
        )
    )
    return IdentityAuthoritySnapshot(
        scope=scope, revision=revision or uuid4(), namespaces=namespaces, assertions=assertions
    )


def confirm(store, attempt, *, staged=False, actual=None):
    if not staged:
        store.stage(attempt)
    reservation = store.reserve(
        attempt.scope, attempt.operation_id, store.snapshot(attempt.scope).token
    )
    actual = attempt if actual is None else actual
    store.record(
        ExposureEvent(
            event_id=uuid4(),
            operation_id=attempt.operation_id,
            scope=attempt.scope,
            observed_at=_OBSERVED,
            state=ExposureState.SENT_CONFIRMED,
            actual_scope=attempt.scope,
            actual_input=actual.input,
            actual_analysis=actual.analysis,
        ),
        reservation,
    )


def blocked(store, attempt):
    store.record(
        ExposureEvent(
            event_id=uuid4(),
            operation_id=attempt.operation_id,
            scope=attempt.scope,
            observed_at=_OBSERVED,
            state=ExposureState.BLOCKED,
        )
    )


def resolve_pair(store, scope, first, second, *assertions):
    confirm(store, first)
    confirm(store, second)
    return EntityResolver(store).resolve(scope, authority=authority(scope, *assertions))


def test_verified_alias_preserves_local_mentions_and_original_snapshot(store, scope):
    first = exposure(scope, "가온기록소", "기록-A", entity_type="기관")
    second = exposure(scope, "Gaon Archive", entity_type="organization")
    a, b = attest(first, "ARC-23"), attest(second, "ARC-23")
    result = resolve_pair(store, scope, first, second, a, b)
    assert result.history.coverage is CoverageStatus.COMPLETE
    (canonical,) = result.history.canonical_entities
    assert canonical.members == (ref(first), ref(second))
    assert canonical.entity_type == "organization"
    assert set(canonical.normalized_names) == {"가온기록소", "기록-a", "gaon archive"}
    assert [item.source_span for item in canonical.mentions] == [
        item.source_span for report in (first, second) for item in report.analysis.mentions
    ]
    (link,) = result.history.links
    assert link.status is IdentityLinkStatus.MATCH
    assert link.reasons == (IdentityReason.VERIFIED_IDENTIFIER,)
    assert {item.assertion_id for item in link.support[0].assertions} == {
        a.assertion_id,
        b.assertion_id,
    }
    original = store.resolve_entity(scope, ref(first), result.token)
    assert original.entity == first.analysis.entities[0]
    assert original.mentions == first.analysis.mentions
    assert original.input == first.input
    assert "가온기록소" not in repr(result)
    assert "ARC-23" not in repr(a)
    assert EntityResolutionResult.model_validate_json(result.model_dump_json()) == result


def test_homonym_and_unknown_or_merely_extracted_issuer_stay_unresolved(store, scope):
    first = exposure(scope, "Élan   Ledger", raw_ids=(Identifier(namespace="asset", value="X08"),))
    second = exposure(
        scope,
        "e\u0301lan ledger",
        raw_ids=(Identifier(issuer="synthetic-registry", namespace="asset", value="X08"),),
    )
    result = resolve_pair(store, scope, first, second)
    (link,) = result.history.links
    assert link.status is IdentityLinkStatus.UNRESOLVED
    assert set(link.reasons) >= {IdentityReason.SHARED_NAME, IdentityReason.UNVERIFIED_IDENTIFIER}
    assert result.history.coverage is CoverageStatus.PARTIAL
    assert result.history.identity_issues == (IdentityIssue.UNRESOLVED_CANDIDATES,)
    assert len(result.history.canonical_entities) == 2


@pytest.mark.parametrize(
    "issuer,namespace,value,reason,status",
    [
        (
            "synthetic-registry",
            "asset",
            "x-01",
            IdentityReason.IDENTIFIER_COLLISION,
            IdentityLinkStatus.NO_MATCH,
        ),
        (
            "another-registry",
            "asset",
            "X-01",
            IdentityReason.INSUFFICIENT_EVIDENCE,
            IdentityLinkStatus.UNRESOLVED,
        ),
        (
            "synthetic-registry",
            "role",
            "X-01",
            IdentityReason.INSUFFICIENT_EVIDENCE,
            IdentityLinkStatus.UNRESOLVED,
        ),
    ],
)
def test_opaque_identifier_and_issuer_namespace_isolation(
    store, scope, issuer, namespace, value, reason, status
):
    first = exposure(scope, "먼빛장부")
    second = exposure(scope, "먼빛장부")
    result = resolve_pair(
        store,
        scope,
        first,
        second,
        attest(first, "X-01"),
        attest(second, value, issuer=issuer, namespace=namespace),
    )
    (link,) = result.history.links
    assert link.status is status
    assert reason in link.reasons


def test_mismatching_types_quarantine_shared_authoritative_id(store, scope):
    first = exposure(scope, "갈피", entity_type="organization")
    second = exposure(scope, "갈피", entity_type="information_system")
    result = resolve_pair(store, scope, first, second, attest(first, "P17"), attest(second, "P17"))
    (link,) = result.history.links
    assert link.status is IdentityLinkStatus.UNRESOLVED
    assert IdentityReason.TYPE_MISMATCH in link.reasons
    assert IdentityIssue.IDENTITY_CONFLICT in result.history.identity_issues


@pytest.mark.parametrize(
    "certainty,hypothetical,expected",
    [
        (StatementCertainty.CERTAIN, False, IdentityLinkStatus.UNRESOLVED),
        (StatementCertainty.UNCERTAIN, False, IdentityLinkStatus.MATCH),
        (StatementCertainty.CERTAIN, True, IdentityLinkStatus.MATCH),
    ],
)
def test_direct_opposed_context_is_a_hold_only(store, scope, certainty, hypothetical, expected):
    a = exposure(
        scope,
        "초문",
        relation=("여울망", StatementPolarity.POSITIVE, StatementCertainty.CERTAIN, False),
    )
    b = exposure(
        scope, "물결", relation=("여울망", StatementPolarity.NEGATIVE, certainty, hypothetical)
    )
    result = resolve_pair(store, scope, a, b, attest(a, "P17"), attest(b, "P17"))
    link = next(item for item in result.history.links if item.left == ref(a))
    assert link.status is expected
    if expected is IdentityLinkStatus.UNRESOLVED:
        opposition = next(
            item for item in link.support if item.reason is IdentityReason.OPPOSED_CONTEXT
        )
        assert len(opposition.statements) == 2
        for evidence in opposition.statements:
            entity = evidence.entity
            statement = store.resolve(
                scope,
                EvidenceReference(
                    scope=scope,
                    operation_id=entity.operation_id,
                    input_id=entity.input_id,
                    analysis_id=entity.analysis_id,
                    statement_id=evidence.statement_id,
                ),
                result.token,
            )
            assert statement.statement.source_spans[0].input_id == entity.input_id
    else:
        assert IdentityReason.OPPOSED_CONTEXT not in link.reasons


def test_relation_can_retrieve_aliases_but_cannot_confirm_them(store, scope):
    args = ("갈음망", StatementPolarity.POSITIVE, StatementCertainty.CERTAIN, False)
    a = exposure(scope, "서문-도움", relation=args)
    b = exposure(scope, "해온-길", relation=args)
    result = resolve_pair(store, scope, a, b)
    link = next(item for item in result.history.links if item.left == ref(a))
    assert link.status is IdentityLinkStatus.UNRESOLVED
    assert IdentityReason.SHARED_CONTEXT in link.reasons


def test_no_transitive_merge_when_a_to_c_lacks_own_support(store, scope):
    a, b, c = (exposure(scope, name) for name in ("가상-연", "가상-빛", "가상-결"))
    for attempt in (a, b, c):
        confirm(store, attempt)
    data = authority(
        scope,
        attest(a, "AX1"),
        attest(b, "AX1"),
        attest(b, "BZ8", namespace="external"),
        attest(c, "BZ8", namespace="external"),
    )
    result = EntityResolver(store).resolve(scope, authority=data)
    assert len(result.history.canonical_entities) == 3
    assert len(result.history.links) == 2
    assert all(link.status is IdentityLinkStatus.UNRESOLVED for link in result.history.links)
    assert all(
        IdentityReason.PAIRWISE_SUPPORT_MISSING in link.reasons for link in result.history.links
    )


def test_history_and_exact_pending_are_separate_until_confirmation(store, scope):
    a, b = exposure(scope, "해온-빛"), exposure(scope, "잔물-별")
    confirm(store, a)
    store.stage(b)
    trusted = authority(scope, attest(a, "R1"), attest(b, "R1", kind=EntityEvidenceKind.PENDING))
    resolver = EntityResolver(store)
    snapshot_before = store.snapshot(scope)
    result = resolver.resolve(scope, authority=trusted, current=b)
    assert store.snapshot(scope) == snapshot_before
    assert result.history.links == ()
    assert result.history.canonical_entities[0].members == (ref(a),)
    (link,) = result.preview.links
    assert link.status is IdentityLinkStatus.MATCH
    assert {link.left.kind, link.right.kind} == {
        EntityEvidenceKind.CONFIRMED,
        EntityEvidenceKind.PENDING,
    }
    assert resolver.is_current(result, authority=trusted, current=b)
    with pytest.raises(EvidenceStoreError, match="unavailable"):
        store.resolve_entity(scope, ref(b, kind=EntityEvidenceKind.PENDING), result.token)
    confirm(store, b, staged=True)
    assert not resolver.is_current(result, authority=trusted, current=b)
    refreshed = resolver.revalidate(result, authority=trusted, current=b)
    assert refreshed.result.history.links == ()
    assert refreshed.result.preview.coverage is CoverageStatus.FAILED
    assert refreshed.withdrawn_preview == (link,)
    assert IdentityInvalidationReason.HISTORY_SNAPSHOT_CHANGED in refreshed.invalidated_by
    assert IdentityInvalidationReason.PENDING_CHANGED in refreshed.invalidated_by
    confirmed = authority(scope, attest(a, "R1"), attest(b, "R1"))
    assert (
        resolver.resolve(scope, authority=confirmed).history.links[0].status
        is IdentityLinkStatus.MATCH
    )


def test_blocked_pending_is_stale_even_without_history_version_change(store, scope):
    a, b = exposure(scope, "등빛-7"), exposure(scope, "저녁-7")
    confirm(store, a)
    store.stage(b)
    trusted = authority(scope, attest(a, "R2"), attest(b, "R2", kind=EntityEvidenceKind.PENDING))
    resolver = EntityResolver(store)
    result = resolver.resolve(scope, authority=trusted, current=b)
    altered = b.model_copy(update={"observed_at": _OBSERVED.replace(day=13)})
    assert not resolver.is_current(result, authority=trusted, current=altered)
    assert resolver.resolve(scope, current=altered).preview.identity_issues == (
        IdentityIssue.PENDING_UNAVAILABLE,
    )
    blocked(store, b)
    assert store.snapshot(scope).token == result.token
    assert not resolver.is_current(result, authority=trusted, current=b)
    refreshed = resolver.revalidate(result, authority=trusted, current=b)
    assert refreshed.withdrawn_preview == result.preview.links
    assert refreshed.result.preview.identity_issues == (IdentityIssue.PENDING_UNAVAILABLE,)


def test_authority_replacement_with_same_revision_withdraws_match(store, scope):
    a, b = exposure(scope, "보름집"), exposure(scope, "작은이름")
    confirm(store, a)
    confirm(store, b)
    attest_a, attest_b = attest(a, "A55"), attest(b, "A55")
    trusted = authority(scope, attest_a, attest_b)
    updated = authority(scope, attest_a, revision=trusted.revision)
    resolver = EntityResolver(store)
    prior = resolver.resolve(scope, authority=trusted)
    assert resolver.is_current(prior, authority=trusted)
    assert not resolver.is_current(prior, authority=updated)
    report = resolver.revalidate(prior, authority=updated)
    assert report.result.token == prior.token
    assert report.withdrawn_history == prior.history.links
    assert report.result.history.links == ()
    assert report.invalidated_by == (
        IdentityInvalidationReason.AUTHORITY_CHANGED,
        IdentityInvalidationReason.SUPPORT_NO_LONGER_CONFIRMED,
    )


def test_eviction_revalidates_and_revokes_old_evidence(scope):
    store = InMemoryEvidenceStore(
        EvidenceStoreLimits(max_inputs_per_scope=2), initial_history_known_empty=True
    )
    a, b = exposure(scope, "진회"), exposure(scope, "푸회")
    confirm(store, a)
    confirm(store, b)
    trusted = authority(scope, attest(a, "F81"), attest(b, "F81"))
    resolver = EntityResolver(store)
    old = resolver.resolve(scope, authority=trusted)
    confirm(store, exposure(scope, "창틀07"))
    assert not resolver.is_current(old, authority=trusted)
    new = resolver.revalidate(old, authority=trusted)
    assert new.withdrawn_history == old.history.links
    assert CoverageIssue.HISTORY_LOST in new.result.history.coverage_issues
    with pytest.raises(EvidenceStoreError, match="stale"):
        store.resolve_entity(scope, ref(b), old.token)
    with pytest.raises(EvidenceStoreError, match="unavailable"):
        store.resolve_entity(scope, ref(a), new.result.token)


def test_partial_and_failed_analyses_surface_coverage_gaps(store, scope):
    a = exposure(scope, "합성문양", status=AnalysisStatus.PARTIAL)
    b = exposure(scope, "합성문양")
    c = exposure(scope, "기댐", status=AnalysisStatus.FAILED)
    confirm(store, c)
    result = resolve_pair(store, scope, a, b, attest(a, "RW2"), attest(b, "RW2"))
    assert result.history.coverage is CoverageStatus.PARTIAL
    assert set(result.history.coverage_issues) == {
        CoverageIssue.ANALYSIS_PARTIAL,
        CoverageIssue.ANALYSIS_FAILED,
    }
    (link,) = result.history.links
    assert link.status is IdentityLinkStatus.UNRESOLVED
    assert IdentityReason.INCOMPLETE_ENDPOINT in link.reasons


@pytest.mark.parametrize(
    "field", ["organization_id", "principal_id", "session_id", "recipient_scope_id"]
)
def test_scope_rejects_cross_partition_authority_and_evidence(store, scope, field):
    stranger = scope.model_copy(update={field: "synthetic-other"})
    a = exposure(scope, "서로-다른-문서")
    b = exposure(stranger, "서로-다른-문서")
    confirm(store, a)
    confirm(store, b)
    resolver = EntityResolver(store)
    result = resolver.resolve(scope, authority=authority(scope, attest(a, "A23")))
    assert result.history.canonical_entities[0].members == (ref(a),)
    assert result.history.links == ()
    with pytest.raises(ValueError, match="does not match the verified scope"):
        resolver.resolve(scope, authority=authority(stranger, attest(b, "A23")))
    with pytest.raises(EvidenceStoreError, match="unavailable"):
        store.resolve_entity(scope, ref(b), result.token)


def test_repeated_exact_source_keeps_receipts_without_same_input_link(store, scope):
    a = exposure(scope, "가람")
    again = a.model_copy(update={"operation_id": uuid4(), "event_id": uuid4()})
    b = exposure(scope, "가여울")
    for attempt in (a, again, b):
        confirm(store, attempt)
    trusted = authority(scope, attest(again, "S4"), attest(b, "S4"))
    result = EntityResolver(store).resolve(scope, authority=trusted)
    (group,) = result.history.canonical_entities
    assert group.members == (ref(a), ref(again), ref(b))
    (link,) = result.history.links
    assert link.left == ref(a)
    assert link.status is IdentityLinkStatus.MATCH
    assert link.support[0].assertions[0].entity == ref(again)


def test_candidate_limit_never_confirms_a_truncated_group(store, scope):
    attempts = tuple(exposure(scope, "흔한-서식") for _ in range(3))
    for attempt in attempts:
        confirm(store, attempt)
    trusted = authority(scope, *(attest(attempt, "G3") for attempt in attempts))
    result = EntityResolver(store, max_candidate_pairs=1).resolve(scope, authority=trusted)
    assert result.history.links == ()
    assert len(result.history.canonical_entities) == 3
    assert result.history.coverage is CoverageStatus.PARTIAL
    assert result.history.identity_issues == (IdentityIssue.CANDIDATE_LIMIT,)


def test_authority_requires_correct_scoped_registration_and_exact_endpoint(store, scope):
    a, b = exposure(scope, "들빛"), exposure(scope, "들빛")
    forged = attest(b, "D7").model_copy(
        update={"entity": ref(b).model_copy(update={"entity_id": uuid4()})}
    )
    with pytest.raises(ValidationError, match="approved issuer namespace"):
        IdentityAuthoritySnapshot(scope=scope, revision=uuid4(), assertions=(forged,))
    result = resolve_pair(store, scope, a, b, attest(a, "D7"), forged)
    (link,) = result.history.links
    assert link.status is IdentityLinkStatus.UNRESOLVED
    assert IdentityReason.VERIFIED_IDENTIFIER not in link.reasons
    assert IdentityIssue.AUTHORITY_REFERENCE_UNAVAILABLE in result.history.identity_issues


def test_long_name_limit_is_an_explicit_assessment_gap(store, scope):
    a = exposure(scope, "긴" * 257)
    b = exposure(scope, "긴" * 257)
    result = resolve_pair(store, scope, a, b, attest(a, "L1"), attest(b, "L1"))
    assert result.history.links == ()
    assert result.history.coverage is CoverageStatus.FAILED
    assert result.history.identity_issues == (IdentityIssue.NAME_LIMIT,)


def test_context_expansion_is_bounded_before_pair_generation(store, scope):
    aliases = tuple(f"alias-{digit}" for digit in range(8))
    a = exposure(
        scope,
        "유리집",
        relation=(" ".join(aliases), StatementPolarity.POSITIVE, StatementCertainty.CERTAIN, False),
    )
    analysis = a.analysis
    neighbor = analysis.entities[1]
    extra_mentions = []
    for alias in aliases:
        start = a.input.text.index(alias)
        span = SourceSpan(input_id=a.input.input_id, start=start, end=start + len(alias))
        extra_mentions.append(
            EntityMention(mention_id=uuid4(), entity_type=neighbor.entity_type, source_span=span)
        )
    neighbor = neighbor.model_copy(
        update={"mention_ids": tuple(item.mention_id for item in extra_mentions)}
    )
    statements = tuple(
        analysis.statements[0].model_copy(update={"statement_id": uuid4()}) for _ in aliases
    )
    expanded = analysis.model_copy(
        update={
            "mentions": (*analysis.mentions, *extra_mentions),
            "entities": (analysis.entities[0], neighbor),
            "statements": statements,
        }
    )
    confirm(store, a.model_copy(update={"analysis": expanded}))
    result = EntityResolver(store, max_evidence_items=40).resolve(scope)
    assert result.history.coverage is CoverageStatus.FAILED
    assert result.history.identity_issues == (IdentityIssue.EVIDENCE_LIMIT,)
    assert result.history.links == ()


def test_pair_proof_expansion_does_not_return_partial_matches(store, scope):
    attempts = tuple(exposure(scope, *(["샘본"] * 8)) for _ in range(3))
    for attempt in attempts:
        confirm(store, attempt)
    trusted = authority(scope, *(attest(attempt, "B7") for attempt in attempts))
    complete = EntityResolver(store).resolve(scope, authority=trusted)
    assert len(complete.history.links) == 3
    result = EntityResolver(store, max_evidence_items=70).resolve(scope, authority=trusted)
    assert result.history.coverage is CoverageStatus.FAILED
    assert result.history.identity_issues == (IdentityIssue.EVIDENCE_LIMIT,)
    assert result.history.links == ()


def test_identity_output_validates_support_and_member_integrity(store, scope):
    a, b, c = (exposure(scope, name) for name in ("물-등", "해-뜰", "물-길"))
    valid = resolve_pair(store, scope, a, b, attest(a, "C7"), attest(b, "C7"))
    (link,) = valid.history.links
    (group,) = valid.history.canonical_entities
    with pytest.raises(ValidationError, match="both independently attested endpoints"):
        IdentityLink.model_validate(
            link.model_copy(
                update={
                    "support": (IdentitySupport(reason=IdentityReason.SHARED_NAME),),
                }
            )
        )
    with pytest.raises(ValidationError, match="refer to a link endpoint"):
        support = link.support[0].model_copy(
            update={
                "assertions": (
                    link.support[0].assertions[0],
                    IdentifierAssertionReference(assertion_id=uuid4(), entity=ref(c)),
                )
            }
        )
        IdentityLink.model_validate(link.model_copy(update={"support": (support,)}))
    with pytest.raises(ValidationError, match="unique within one scope"):
        CanonicalEntity.model_validate(group.model_copy(update={"members": (ref(a), ref(a))}))
    with pytest.raises(ValidationError, match="mention evidence must refer to a member"):
        CanonicalEntity.model_validate(group.model_copy(update={"members": (ref(a), ref(c))}))
