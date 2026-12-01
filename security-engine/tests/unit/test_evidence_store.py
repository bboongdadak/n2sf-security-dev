from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import uuid4

import pytest
from pydantic import ValidationError

from security_engine.core.models import (
    AnalysisIssueCode,
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    CoverageIssue,
    CoverageStatus,
    Entity,
    EntityReference,
    EvidenceReference,
    EvidenceStoreLimits,
    ExposureEvent,
    ExposureState,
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
)
from security_engine.storage import EvidenceStoreError, InMemoryEvidenceStore

NOW = datetime(2026, 12, 1, tzinfo=UTC)
TEXT = "합성 조직 e\u0301🙂\n가상 일정"


@pytest.fixture
def scope():
    return ScopeKey(
        organization_id="synthetic-org",
        principal_id="synthetic-user",
        session_id="synthetic-session",
        recipient_scope_id="synthetic-recipient",
    )


@pytest.fixture
def store():
    return InMemoryEvidenceStore(initial_history_known_empty=True)


def make_input(
    scope, *, text=TEXT, direction=InputDirection.INPUT, route="synthetic-route", request_id=None
):
    return InputData(
        input_id=uuid4(),
        context=InputContext(
            request_id=request_id if request_id is not None else uuid4(),
            direction=direction,
            organization_id=scope.organization_id,
            principal_id=scope.principal_id,
            session_id=scope.session_id,
            destination_id=route,
        ),
        text=text,
    )


def analyze(source, status=AnalysisStatus.SUCCESS, *, inferred=False):
    fields = {
        "input": source,
        "metadata": AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic-test"),
        "status": status,
        "issues": () if status is AnalysisStatus.SUCCESS else (AnalysisIssueCode.INCOMPLETE,),
    }
    if status is AnalysisStatus.FAILED:
        return AnalysisResult(**fields)
    entity = Entity(entity_id=uuid4(), entity_type="synthetic_project")
    spans = (
        SourceSpan(input_id=source.input_id, start=0, end=2),
        SourceSpan(input_id=source.input_id, start=6, end=9),
    )
    direct = Statement(
        statement_id=uuid4(),
        subject=EntityReference(entity_id=entity.entity_id),
        predicate="synthetic_observation",
        object=LiteralValue(datatype=LiteralDatatype.STRING, value="합성 관측"),
        polarity=StatementPolarity.NEGATIVE,
        certainty=StatementCertainty.UNCERTAIN,
        is_hypothetical=True,
        origin=StatementOrigin.EXTRACTED,
        source_spans=spans,
    )
    statements = (direct,)
    if inferred:
        statements += (
            direct.model_copy(
                update={
                    "statement_id": uuid4(),
                    "origin": StatementOrigin.INFERRED,
                    "source_spans": (),
                    "derived_from": (direct.statement_id,),
                }
            ),
        )
    return AnalysisResult(**fields, entities=(entity,), statements=statements)


def planned(scope, *, source=None, analysis_status=AnalysisStatus.SUCCESS, inferred=False):
    source = source if source is not None else make_input(scope)
    return PendingExposure(
        event_id=uuid4(),
        operation_id=uuid4(),
        scope=scope,
        observed_at=NOW,
        input=source,
        analysis=analyze(source, analysis_status, inferred=inferred) if analysis_status else None,
    )


def outcome(
    pending, state=ExposureState.SENT_CONFIRMED, *, actual_scope=None, actual=None, analysis=None
):
    return ExposureEvent(
        event_id=uuid4(),
        operation_id=pending.operation_id,
        scope=pending.scope,
        observed_at=NOW + timedelta(seconds=1),
        state=state,
        actual_scope=actual_scope,
        actual_input=actual,
        actual_analysis=analysis,
    )


def confirm(pending):
    return outcome(
        pending, actual_scope=pending.scope, actual=pending.input, analysis=pending.analysis
    )


def reserve(store, pending):
    store.stage(pending)
    return store.reserve(pending.scope, pending.operation_id, store.snapshot(pending.scope).token)


def sent(store, pending):
    owner = reserve(store, pending)
    return store.record(confirm(pending), owner)


def reference(pending, *, analysis=None, statement_index=0):
    analysis = analysis if analysis is not None else pending.analysis
    return EvidenceReference(
        scope=pending.scope,
        operation_id=pending.operation_id,
        input_id=analysis.input.input_id,
        analysis_id=analysis.metadata.analysis_id,
        statement_id=analysis.statements[statement_index].statement_id,
    )


def test_two_confirmed_inputs_and_exact_unicode_provenance(store, scope):
    first = planned(scope)
    second = planned(scope)
    first_receipt = sent(store, first)
    second_receipt = sent(store, second)
    view = store.snapshot(scope)
    assert view.coverage is CoverageStatus.COMPLETE
    assert [item.receipt for item in view.confirmed] == [first_receipt, second_receipt]
    assert first_receipt.sequence < second_receipt.sequence
    assert view.delivery_unknown == ()
    for pending, receipt in ((first, first_receipt), (second, second_receipt)):
        resolved = store.resolve(scope, reference(pending), view.token)
        assert resolved.receipt == receipt
        assert resolved.input == pending.input
        assert resolved.statement == pending.analysis.statements[0]
        assert [
            resolved.input.text[span.start : span.end] for span in resolved.statement.source_spans
        ] == ["합성", "e\u0301🙂"]


@pytest.mark.parametrize(
    "field",
    ["organization_id", "principal_id", "session_id", "recipient_scope_id"],
)
def test_all_four_scope_boundaries_isolate_history_and_reference(store, scope, field):
    other = scope.model_copy(update={field: "different"})
    first = planned(scope)
    second = planned(other)
    sent(store, first)
    sent(store, second)

    view = store.snapshot(other)
    assert [item.input for item in view.confirmed] == [second.input]
    with pytest.raises(EvidenceStoreError):
        store.resolve(other, reference(first), view.token)
    with pytest.raises(EvidenceStoreError):
        store.resolve(other, reference(first).model_copy(update={"scope": other}), view.token)


@pytest.mark.parametrize(
    "field", ["organization_id", "principal_id", "session_id", "destination_id"]
)
def test_missing_input_context_never_enters_evidence_history(store, scope, field):
    source = make_input(scope)
    source = source.model_copy(update={"context": source.context.model_copy(update={field: None})})
    with pytest.raises(ValueError):
        store.stage(planned(scope, source=source))
    assert store.snapshot(scope).confirmed == ()
    view = store.snapshot(None)
    assert view.token is None
    assert view.confirmed == view.delivery_unknown == ()
    assert view.coverage is CoverageStatus.FAILED
    assert CoverageIssue.UNVERIFIED_SCOPE in view.issues


def test_wrong_principal_and_unforwarded_output_are_rejected(store, scope):
    other = scope.model_copy(update={"principal_id": "different"})
    with pytest.raises(ValueError):
        store.stage(planned(scope, source=make_input(other)))
    with pytest.raises(ValueError):
        store.stage(planned(scope, source=make_input(scope, direction=InputDirection.OUTPUT)))
    assert store.snapshot(scope).confirmed == ()


@pytest.mark.parametrize("field", ["operation_id", "input_id", "analysis_id", "statement_id"])
def test_unresolved_identifier_is_rejected(store, scope, field):
    pending = planned(scope)
    sent(store, pending)
    view = store.snapshot(scope)
    bad_ref = reference(pending).model_copy(update={field: uuid4()})
    with pytest.raises(EvidenceStoreError):
        store.resolve(scope, bad_ref, view.token)


def test_inferred_statement_is_not_a_direct_text_reference(store, scope):
    pending = planned(scope, inferred=True)
    sent(store, pending)
    view = store.snapshot(scope)
    assert store.resolve(scope, reference(pending), view.token).statement.source_spans
    with pytest.raises(EvidenceStoreError):
        store.resolve(scope, reference(pending, statement_index=1), view.token)


def test_pending_and_blocked_are_excluded_and_may_not_be_confirmed(store, scope):
    pending = planned(scope)
    staged = store.stage(pending)
    assert staged.state is ExposureState.PENDING
    view = store.snapshot(scope)
    assert view.confirmed == view.delivery_unknown == ()
    with pytest.raises(EvidenceStoreError):
        store.resolve(scope, reference(pending), view.token)

    blocked = store.record(outcome(pending, ExposureState.BLOCKED))
    assert blocked.state is ExposureState.BLOCKED
    view = store.snapshot(scope)
    assert view.confirmed == view.delivery_unknown == ()
    assert view.coverage is CoverageStatus.COMPLETE
    with pytest.raises(EvidenceStoreError):
        store.resolve(scope, reference(pending), view.token)
    with pytest.raises(EvidenceStoreError):
        store.reserve(scope, pending.operation_id, view.token)
    with pytest.raises(EvidenceStoreError):
        store.record(confirm(pending))


def test_unknown_is_separate_blocks_chaining_and_requires_exact_reconciliation(store, scope):
    pending = planned(scope)
    owner = reserve(store, pending)
    unknown_event = outcome(pending, ExposureState.DELIVERY_UNKNOWN)
    unknown = store.record(unknown_event, owner)
    view = store.snapshot(scope)
    assert view.confirmed == ()
    assert view.delivery_unknown == (unknown,)
    assert CoverageIssue.DELIVERY_UNKNOWN in view.issues
    assert view.coverage is not CoverageStatus.COMPLETE
    with pytest.raises(EvidenceStoreError):
        store.resolve(scope, reference(pending), view.token)
    with pytest.raises(EvidenceStoreError):
        store.record(outcome(pending, ExposureState.BLOCKED), owner)
    retry = planned(scope)
    store.stage(retry)
    with pytest.raises(EvidenceStoreError):
        store.reserve(scope, retry.operation_id, store.snapshot(scope).token)
    with pytest.raises(EvidenceStoreError):
        store.record(confirm(pending))

    earlier_confirmation = confirm(pending).model_copy(update={"observed_at": NOW})
    confirmation = store.record(earlier_confirmation, owner)
    current = store.snapshot(scope)
    assert current.coverage is CoverageStatus.COMPLETE
    assert current.delivery_unknown == ()
    assert [item.receipt for item in current.confirmed] == [confirmation]
    assert confirmation.sequence > unknown.sequence
    assert confirmation.observed_at < unknown.observed_at
    assert store.record(unknown_event) == unknown
    assert store.snapshot(scope) == current


def test_confirmed_uses_transformed_snapshot_only_and_rejects_candidate_analysis(store, scope):
    pending = planned(scope)
    owner = reserve(store, pending)
    transformed = make_input(
        scope, text="마스킹됨 e\u0301🙂\n가상 일정", request_id=pending.input.context.request_id
    )
    with pytest.raises(ValueError):
        store.record(
            outcome(pending, actual_scope=scope, actual=transformed, analysis=pending.analysis),
            owner,
        )
    reused_id = transformed.model_copy(update={"input_id": pending.input.input_id})
    with pytest.raises(ValueError):
        store.record(outcome(pending, actual_scope=scope, actual=reused_id), owner)

    analysis = analyze(transformed)
    receipt = store.record(
        outcome(pending, actual_scope=scope, actual=transformed, analysis=analysis), owner
    )
    assert receipt.candidate_input_id == pending.input.input_id
    assert receipt.actual_input_id == transformed.input_id
    view = store.snapshot(scope)
    assert [item.input for item in view.confirmed] == [transformed]
    assert view.confirmed[0].analysis == analysis
    assert store.resolve(scope, reference(pending, analysis=analysis), view.token).input.text == (
        transformed.text
    )
    with pytest.raises(EvidenceStoreError):
        store.resolve(scope, reference(pending), view.token)


def test_confirmed_snapshot_cannot_belong_to_another_request(store, scope):
    pending = planned(scope)
    owner = reserve(store, pending)
    other_request = make_input(scope)
    with pytest.raises(EvidenceStoreError):
        store.record(
            outcome(
                pending, actual_scope=scope, actual=other_request, analysis=analyze(other_request)
            ),
            owner,
        )
    assert store.operation(scope, pending.operation_id).state is ExposureState.PENDING
    assert store.record(confirm(pending), owner).state is ExposureState.SENT_CONFIRMED


def test_mismatched_recipient_creates_gap_without_copying_foreign_data(store, scope):
    actual_scope = scope.model_copy(update={"recipient_scope_id": "other-recipient"})
    prior_actual = planned(actual_scope)
    sent(store, prior_actual)
    prior_actual_view = store.snapshot(actual_scope)
    assert prior_actual_view.coverage is CoverageStatus.COMPLETE

    pending = planned(scope)
    owner = reserve(store, pending)
    foreign = make_input(actual_scope)
    event = outcome(pending, actual_scope=actual_scope, actual=foreign, analysis=analyze(foreign))
    receipt = store.record(event, owner)
    assert receipt.state is ExposureState.DELIVERY_UNKNOWN
    assert receipt.actual_input_id is None
    assert receipt.actual_analysis_id is None
    view = store.snapshot(scope)
    assert view.confirmed == ()
    assert view.delivery_unknown == (receipt,)
    assert CoverageIssue.ROUTE_MISMATCH in view.issues
    actual_view = store.snapshot(actual_scope)
    assert actual_view.confirmed == prior_actual_view.confirmed
    assert actual_view.delivery_unknown == ()
    assert actual_view.coverage is CoverageStatus.PARTIAL
    assert CoverageIssue.ROUTE_MISMATCH in actual_view.issues
    assert CoverageIssue.HISTORY_LOST in actual_view.issues
    with pytest.raises(EvidenceStoreError):
        store.resolve(actual_scope, reference(prior_actual), prior_actual_view.token)
    with pytest.raises(EvidenceStoreError):
        store.operation(actual_scope, pending.operation_id)
    assert store.record(event) == receipt
    assert store.snapshot(actual_scope) == actual_view


def test_mismatch_settles_during_scope_capacity_exhaustion(scope):
    store = InMemoryEvidenceStore(
        limits=EvidenceStoreLimits(max_scopes=1), initial_history_known_empty=True
    )
    pending = planned(scope)
    owner = reserve(store, pending)
    recipient = scope.model_copy(update={"recipient_scope_id": "other-recipient"})
    mismatched = outcome(pending, actual_scope=recipient)
    assert store.record(mismatched, owner).state is ExposureState.DELIVERY_UNKNOWN
    assert CoverageIssue.ROUTE_MISMATCH in store.snapshot(scope).issues
    limited = store.snapshot(recipient)
    assert limited.token is None
    assert limited.coverage is CoverageStatus.FAILED
    assert CoverageIssue.STORAGE_LIMIT in limited.issues


def test_new_route_mismatch_invalidates_affected_view_even_when_gap_already_exists(store, scope):
    recipient = scope.model_copy(update={"recipient_scope_id": "actual-recipient"})
    another_source = scope.model_copy(update={"recipient_scope_id": "other-planned-recipient"})
    pending_actual = planned(recipient)
    actual_owner = reserve(store, pending_actual)

    views = [store.snapshot(recipient)]
    for planned_scope in (scope, another_source):
        pending = planned(planned_scope)
        owner = reserve(store, pending)
        assert store.record(outcome(pending, actual_scope=recipient), owner).state is (
            ExposureState.DELIVERY_UNKNOWN
        )
        views.append(store.snapshot(recipient))
    assert views[1].issues == views[2].issues
    assert len({view.token for view in views}) == 3
    assert store.record(confirm(pending_actual), actual_owner).state is ExposureState.SENT_CONFIRMED
    assert CoverageIssue.HISTORY_LOST in store.snapshot(recipient).issues


def test_late_verified_misroute_after_unknown_is_bounded_and_updates_both_scopes(scope):
    store = InMemoryEvidenceStore(
        limits=EvidenceStoreLimits(max_operations_per_scope=1), initial_history_known_empty=True
    )
    pending = planned(scope)
    owner = reserve(store, pending)
    unknown_event = outcome(pending, ExposureState.DELIVERY_UNKNOWN)
    unknown = store.record(unknown_event, owner)
    recipient = scope.model_copy(update={"recipient_scope_id": "actual-recipient"})
    other = scope.model_copy(update={"recipient_scope_id": "conflicting-recipient"})
    prior = store.snapshot(recipient)

    mismatch = outcome(pending, actual_scope=recipient)
    routed = store.record(mismatch, owner)
    assert routed.state is ExposureState.DELIVERY_UNKNOWN
    assert routed.sequence > unknown.sequence
    assert store.snapshot(scope).delivery_unknown == (routed,)
    actual = store.snapshot(recipient)
    assert actual.token != prior.token
    assert CoverageIssue.HISTORY_LOST in actual.issues
    with pytest.raises(EvidenceStoreError):
        store.record(outcome(pending, actual_scope=other), owner)
    assert store.snapshot(other).coverage is CoverageStatus.COMPLETE

    receipt = store.record(confirm(pending), owner)
    after = store.snapshot(scope)
    assert receipt.sequence > routed.sequence
    assert after.delivery_unknown == ()
    assert CoverageIssue.ROUTE_MISMATCH in after.issues
    assert store.record(mismatch) == routed
    assert store.record(unknown_event) == unknown
    assert store.snapshot(scope) == after
    assert store.snapshot(recipient) == actual


@pytest.mark.parametrize(
    ("status", "issue"),
    [
        (AnalysisStatus.PARTIAL, CoverageIssue.ANALYSIS_PARTIAL),
        (AnalysisStatus.FAILED, CoverageIssue.ANALYSIS_FAILED),
        (None, CoverageIssue.ANALYSIS_MISSING),
    ],
)
def test_incomplete_extraction_does_not_erase_delivery_or_imply_safety(store, scope, status, issue):
    pending = planned(scope, analysis_status=status)
    staged = store.stage(pending)
    assert staged.candidate_analysis_status is status
    owner = store.reserve(scope, pending.operation_id, store.snapshot(scope).token)
    receipt = store.record(confirm(pending), owner)
    view = store.snapshot(scope)
    assert receipt.state is ExposureState.SENT_CONFIRMED
    assert view.confirmed[0].analysis == pending.analysis
    assert issue in view.issues
    assert view.coverage is not CoverageStatus.COMPLETE
    if status is AnalysisStatus.PARTIAL:
        assert store.resolve(scope, reference(pending), view.token).statement.source_spans


def test_replays_return_original_receipts_without_resending_or_version_change(store, scope):
    pending = planned(scope)
    stage_receipt = store.stage(pending)
    owner = store.reserve(scope, pending.operation_id, store.snapshot(scope).token)
    event = confirm(pending)
    receipt = store.record(event, owner)
    view = store.snapshot(scope)

    assert store.stage(pending) == stage_receipt
    assert store.record(event) == receipt
    assert store.snapshot(scope) == view
    assert store.operation(scope, pending.operation_id) == receipt
    with pytest.raises(EvidenceStoreError):
        store.reserve(scope, pending.operation_id, view.token)
    with pytest.raises(EvidenceStoreError):
        store.stage(pending.model_copy(update={"event_id": uuid4()}))
    with pytest.raises(EvidenceStoreError):
        store.record(event.model_copy(update={"event_id": uuid4()}), owner)
    with pytest.raises(EvidenceStoreError):
        store.record(event.model_copy(update={"observed_at": NOW}), owner)
    assert store.snapshot(scope) == view


def test_new_attempt_may_resend_exact_input_but_cannot_rebind_immutable_ids(store, scope):
    pending = planned(scope)
    sent(store, pending)
    retry = pending.model_copy(update={"event_id": uuid4(), "operation_id": uuid4()})
    sent(store, retry)
    assert len(store.snapshot(scope).confirmed) == 2

    next_pending = planned(scope)
    for changes in (
        {"input": pending.input.model_copy(update={"text": "다른 합성 원문"}), "analysis": None},
        {
            "analysis": next_pending.analysis.model_copy(
                update={"metadata": pending.analysis.metadata}
            )
        },
    ):
        with pytest.raises(EvidenceStoreError):
            store.stage(next_pending.model_copy(update=changes))


def test_event_id_conflicts_across_operations_in_same_scope(store, scope):
    first = planned(scope)
    store.stage(first)
    second = planned(scope).model_copy(update={"event_id": first.event_id})
    with pytest.raises(EvidenceStoreError):
        store.stage(second)


def test_reservation_rejects_cross_scope_cross_epoch_and_stale_tokens(store, scope):
    original = store.snapshot(scope).token
    pending = planned(scope)
    store.stage(pending)
    foreign_scope = scope.model_copy(update={"session_id": "another-session"})
    foreign = store.snapshot(foreign_scope).token
    another_store = InMemoryEvidenceStore(initial_history_known_empty=True)
    another_store.stage(pending)
    for token in (foreign, another_store.snapshot(scope).token):
        with pytest.raises(EvidenceStoreError):
            store.reserve(scope, pending.operation_id, token)

    store.mark_history_lost(scope)
    with pytest.raises(EvidenceStoreError):
        store.reserve(scope, pending.operation_id, original)
    owner = store.reserve(scope, pending.operation_id, store.snapshot(scope).token)
    assert CoverageIssue.RESERVATION_ACTIVE in store.snapshot(scope).issues
    assert store.record(confirm(pending), owner).state is ExposureState.SENT_CONFIRMED
    assert CoverageIssue.HISTORY_LOST in store.snapshot(scope).issues


def test_two_requests_can_never_reserve_same_scope_snapshot(store, scope):
    pending = [planned(scope), planned(scope)]
    for item in pending:
        store.stage(item)
    version = store.snapshot(scope).token
    barrier = Barrier(2, timeout=5)

    def try_reserve(item):
        barrier.wait()
        try:
            return item, store.reserve(scope, item.operation_id, version)
        except EvidenceStoreError:
            return item, None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(try_reserve, pending))
    ((winner, owner),) = [(item, owner) for item, owner in results if owner is not None]
    (loser,) = [item for item, owner in results if owner is None]
    during = store.snapshot(scope)
    assert during.confirmed == ()
    with pytest.raises(EvidenceStoreError):
        store.reserve(scope, loser.operation_id, during.token)
    store.record(confirm(winner), owner)
    after = store.snapshot(scope)
    assert during.confirmed == ()
    assert [item.input for item in after.confirmed] == [winner.input]
    with pytest.raises(EvidenceStoreError):
        store.reserve(scope, loser.operation_id, version)
    loser_owner = store.reserve(scope, loser.operation_id, after.token)
    with pytest.raises(EvidenceStoreError):
        store.record(confirm(loser), owner)
    assert store.record(confirm(loser), loser_owner).state is ExposureState.SENT_CONFIRMED


def test_concurrent_reservations_in_different_scopes_are_independent(store, scope):
    second_scope = scope.model_copy(update={"session_id": "different"})
    pending = [planned(scope), planned(second_scope)]
    for item in pending:
        store.stage(item)
    barrier = Barrier(2, timeout=5)

    def send(item):
        token = store.snapshot(item.scope).token
        barrier.wait()
        owner = store.reserve(item.scope, item.operation_id, token)
        return store.record(confirm(item), owner)

    with ThreadPoolExecutor(max_workers=2) as pool:
        receipts = list(pool.map(send, pending))
    assert {item.scope for item in receipts} == {scope, second_scope}


def test_eviction_invalidates_reference_but_keeps_receipt_and_loss(scope):
    store = InMemoryEvidenceStore(
        limits=EvidenceStoreLimits(max_inputs_per_scope=1), initial_history_known_empty=True
    )
    first = planned(scope)
    owner = reserve(store, first)
    event = confirm(first)
    receipt = store.record(event, owner)
    before = store.snapshot(scope)
    assert store.resolve(scope, reference(first), before.token).input == first.input

    second = planned(scope)
    sent(store, second)
    after = store.snapshot(scope)
    assert [item.input for item in after.confirmed] == [second.input]
    assert CoverageIssue.HISTORY_LOST in after.issues
    assert CoverageIssue.STORAGE_LIMIT in after.issues
    assert after.coverage is not CoverageStatus.COMPLETE
    assert before.confirmed[0].input == first.input
    for view in (before, after):
        with pytest.raises(EvidenceStoreError):
            store.resolve(scope, reference(first), view.token)
    assert store.record(event) == receipt
    assert store.snapshot(scope) == after


def test_scope_and_operation_caps_do_not_strand_confirmations_or_reopen_receipts(scope):
    store = InMemoryEvidenceStore(
        limits=EvidenceStoreLimits(max_scopes=1, max_operations_per_scope=1),
        initial_history_known_empty=True,
    )
    other = scope.model_copy(update={"session_id": "other"})
    assert store.snapshot(other).coverage is CoverageStatus.COMPLETE
    pending = planned(scope)
    owner = reserve(store, pending)
    with pytest.raises(EvidenceStoreError):
        store.stage(planned(scope))
    with pytest.raises(EvidenceStoreError):
        store.stage(planned(other))
    limited = store.snapshot(other)
    assert limited.token is None
    assert limited.coverage is CoverageStatus.FAILED
    assert CoverageIssue.STORAGE_LIMIT in limited.issues
    event = confirm(pending)
    receipt = store.record(event, owner)
    assert store.record(event) == receipt
    assert store.stage(pending).state is ExposureState.PENDING
    assert store.operation(scope, pending.operation_id) == receipt


def test_oversized_actual_keeps_confirmed_disposition_without_candidate_substitution(scope):
    store = InMemoryEvidenceStore(
        limits=EvidenceStoreLimits(max_bytes_per_scope=4096), initial_history_known_empty=True
    )
    pending = planned(scope)
    oversized = make_input(scope, text="합" * 5000, request_id=pending.input.context.request_id)
    with pytest.raises(EvidenceStoreError):
        store.stage(planned(scope, source=oversized, analysis_status=None))

    owner = reserve(store, pending)
    event = outcome(pending, actual_scope=scope, actual=oversized)
    receipt = store.record(event, owner)
    view = store.snapshot(scope)
    assert receipt.state is ExposureState.SENT_CONFIRMED
    assert receipt.actual_input_id == oversized.input_id
    assert view.confirmed == ()
    assert CoverageIssue.HISTORY_LOST in view.issues
    assert CoverageIssue.STORAGE_LIMIT in view.issues
    assert view.coverage is not CoverageStatus.COMPLETE
    assert store.record(event) == receipt


@pytest.mark.parametrize("field", ["max_entities_per_scope", "max_statements_per_scope"])
def test_artifact_caps_evict_confirmed_history_even_when_input_count_fits(scope, field):
    store = InMemoryEvidenceStore(
        limits=EvidenceStoreLimits(**{field: 1}), initial_history_known_empty=True
    )
    first, second = planned(scope), planned(scope)
    sent(store, first)
    sent(store, second)
    view = store.snapshot(scope)
    assert [item.input for item in view.confirmed] == [second.input]
    assert CoverageIssue.HISTORY_LOST in view.issues


def test_default_store_cannot_treat_restart_or_explicit_history_loss_as_empty(store, scope):
    old = store.snapshot(scope)
    restarted = InMemoryEvidenceStore()
    view = restarted.snapshot(scope)
    assert view.confirmed == ()
    assert view.coverage is CoverageStatus.FAILED
    assert CoverageIssue.HISTORY_UNVERIFIED in view.issues
    assert view.token != old.token

    pending = planned(scope)
    sent(store, pending)
    prior = store.snapshot(scope)
    store.mark_history_lost(scope)
    after = store.snapshot(scope)
    assert after.confirmed == prior.confirmed
    assert after.coverage is CoverageStatus.PARTIAL
    assert CoverageIssue.HISTORY_LOST in after.issues
    with pytest.raises(EvidenceStoreError):
        store.resolve(scope, reference(pending), prior.token)
    assert store.resolve(scope, reference(pending), after.token).input == pending.input


def test_strict_models_and_repr_keep_raw_inputs_and_recipient_out_of_diagnostics(store, scope):
    pending = planned(scope)
    assert "synthetic-recipient" not in repr(scope)
    assert TEXT not in repr(pending)
    with pytest.raises(ValidationError) as error:
        store.stage(pending.model_copy(update={"observed_at": datetime(2026, 12, 1)}))
    assert TEXT not in str(error.value)
    assert store.snapshot(scope).confirmed == ()
