import hashlib
import json
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from security_engine.api.admin import create_app
from security_engine.api.admin_models import (
    AnalysisIngest,
    BrowserObservation,
    DecisionIngest,
    TransmissionIngest,
)
from security_engine.core.models import (
    AnalysisIssueCode,
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    InputContext,
    InputData,
    InputDirection,
    ScopeKey,
)
from security_engine.engines.classification import (
    ClassificationPolicy,
    ClassificationReason,
    PublicApproval,
    SecurityGrade,
    StatementRule,
    classify,
)
from security_engine.storage.admin import AdminStore, AuditConflict, AuditNotFound
from security_engine.storage.admin_db import AdminBase

NOW = datetime(2026, 12, 1, 9, tzinfo=UTC)
TOKEN = "synthetic-ingestion-token-for-tests-only"


def test_browser_and_engine_requests_share_search_without_sharing_evidence(store):
    event = BrowserObservation(
        request_id=uuid4(), observed_at=NOW, provider="claude.ai", reason="restricted_key"
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(store.ingest_browser_observation, [event, event]))
    assert sum(result["created"] for result in results) == 1
    with pytest.raises(AuditConflict):
        store.ingest_analysis(analysis(request_id=event.request_id))
    source = analysis()
    store.ingest_analysis(source)
    with pytest.raises(AuditConflict):
        store.ingest_browser_observation(
            event.model_copy(update={"request_id": source.result.input.context.request_id})
        )
    assert store.list_requests(outcome="BROWSER_ONLY")["total"] == 1
    assert store.overview()["total_requests"] == 2


def analysis(*, request_id=None, scope=None, value="공개 문서", variant="original", failed=False):
    scope = scope or ScopeKey(
        organization_id="synthetic-org",
        principal_id="synthetic-user",
        session_id="synthetic-session",
        recipient_scope_id="synthetic-recipient",
    )
    source = InputData(
        input_id=uuid4(),
        text=value,
        context=InputContext(
            request_id=request_id or uuid4(),
            direction=InputDirection.INPUT,
            organization_id=scope.organization_id,
            principal_id=scope.principal_id,
            session_id=scope.session_id,
            destination_id="synthetic-llm",
            received_at=NOW,
        ),
    )
    result = AnalysisResult(
        input=source,
        metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic-test"),
        status=AnalysisStatus.FAILED if failed else AnalysisStatus.SUCCESS,
        issues=(AnalysisIssueCode.PROCESSING_ERROR,) if failed else (),
    )
    return AnalysisIngest(scope=scope, variant=variant, result=result)


def decision(source, action="ALLOW"):
    return DecisionIngest(
        decision_id=uuid4(),
        request_id=source.result.input.context.request_id,
        analysis_id=source.result.metadata.analysis_id,
        action=action,
        reason_code="synthetic.policy",
        policy_version="synthetic-v1",
        created_at=NOW,
    )


def transmission(source, verdict, *, outcome="UPSTREAM_RESPONDED", verified=True, attempt_id=None):
    forwarded = outcome != "NOT_FORWARDED"
    return TransmissionIngest(
        event_id=uuid4(),
        attempt_id=attempt_id or uuid4(),
        request_id=verdict.request_id,
        decision_id=verdict.decision_id,
        payload_analysis_id=source.result.metadata.analysis_id if forwarded else None,
        payload_text_hash=(
            hashlib.sha256(source.result.input.text.encode()).hexdigest() if forwarded else None
        ),
        outcome=outcome,
        observed_at=NOW,
        upstream_status=200 if outcome == "UPSTREAM_RESPONDED" else None,
        actual_recipient_scope_id=source.scope.recipient_scope_id
        if verified and forwarded
        else None,
        verified_delivery=verified and forwarded,
    )


@pytest.fixture(params=["sqlite", "postgresql"])
def database_url(request, tmp_path):
    if request.param == "sqlite":
        yield f"sqlite:///{tmp_path / 'audit.db'}"
        return
    url = os.getenv("N2SF_TEST_DATABASE_URL", os.getenv("ADMIN_TEST_DATABASE_URL"))
    if not url:
        pytest.skip("set N2SF_TEST_DATABASE_URL to run PostgreSQL audit tests")
    from sqlalchemy.engine import make_url

    schema = "admin_test_" + uuid4().hex
    engine = create_engine(url, hide_parameters=True)
    with engine.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    scoped = make_url(url).update_query_dict({"options": f"-csearch_path={schema}"})
    try:
        yield scoped.render_as_string(hide_password=False)
    finally:
        with engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        engine.dispose()


@pytest.fixture
def store(database_url):
    instance = AdminStore(database_url, create_schema=True)
    yield instance
    instance.close()


def seed_allowed(store):
    source = analysis()
    verdict = decision(source)
    event = transmission(source, verdict)
    store.ingest_analysis(source)
    store.ingest_decision(verdict)
    store.ingest_transmission(event)
    return source, verdict, event


def test_analysis_replay_and_identifier_conflict(store):
    source = analysis()
    assert store.ingest_analysis(source)["created"]
    assert not store.ingest_analysis(source)["created"]
    changed = source.model_copy(update={"variant": "masked"})
    with pytest.raises(AuditConflict, match="identifier_content"):
        store.ingest_analysis(changed)
    assert store.list_requests()["total"] == 1


def test_request_cannot_move_to_another_recipient_scope(store):
    source = analysis()
    store.ingest_analysis(source)
    other = source.scope.model_copy(update={"recipient_scope_id": "other-recipient"})
    duplicate_request = analysis(request_id=source.result.input.context.request_id, scope=other)
    with pytest.raises(AuditConflict, match="request_scope"):
        store.ingest_analysis(duplicate_request)


def test_reusing_input_id_with_different_text_is_rejected(store):
    source = analysis()
    store.ingest_analysis(source)
    altered = analysis(request_id=source.result.input.context.request_id, value="different")
    altered = altered.model_copy(
        update={
            "result": altered.result.model_copy(
                update={
                    "input": altered.result.input.model_copy(
                        update={"input_id": source.result.input.input_id}
                    )
                }
            )
        }
    )
    with pytest.raises(AuditConflict, match="input_snapshot"):
        store.ingest_analysis(altered)


def test_cross_request_decision_is_rejected(store):
    first, second = analysis(), analysis()
    store.ingest_analysis(first)
    store.ingest_analysis(second)
    invalid = decision(first).model_copy(
        update={"request_id": second.result.input.context.request_id}
    )
    with pytest.raises(AuditConflict, match="decision_analysis_request"):
        store.ingest_decision(invalid)


def test_event_replay_does_not_duplicate_counts(store):
    source, verdict, event = seed_allowed(store)
    assert not store.ingest_decision(verdict)["created"]
    assert not store.ingest_transmission(event)["created"]
    assert len(store.detail(verdict.request_id)["transmission_events"]) == 1
    assert len(store.exposure_state(source.scope)["confirmed"]) == 1
    assert store.overview()["transmissions"]["UPSTREAM_RESPONDED"] == 1


@pytest.mark.parametrize("action", ["BLOCK", "HOLD"])
def test_nonforwarded_decisions_are_not_exposure(store, action):
    source = analysis()
    verdict = decision(source, action)
    store.ingest_analysis(source)
    store.ingest_decision(verdict)
    store.ingest_transmission(transmission(source, verdict, outcome="NOT_FORWARDED"))
    state = store.exposure_state(source.scope)
    assert state["confirmed"] == state["uncertain"] == []
    with pytest.raises(AuditConflict, match="blocked_decision"):
        store.ingest_transmission(transmission(source, verdict))


def test_mask_exposes_only_reanalyzed_transformed_payload(store):
    original = analysis(value="합성 비용 100만원")
    masked = analysis(
        request_id=original.result.input.context.request_id,
        value="합성 비용 [마스킹됨]",
        variant="masked",
    )
    store.ingest_analysis(original)
    store.ingest_analysis(masked)
    verdict = decision(masked, "MASK")
    store.ingest_decision(verdict)
    with pytest.raises(AuditConflict, match="mask_requires_final"):
        store.ingest_transmission(transmission(original, verdict))
    store.ingest_transmission(transmission(masked, verdict))
    entries = store.exposure_state(masked.scope)["confirmed"]
    assert len(entries) == 1
    assert entries[0]["analysis"]["input"]["text"] == "합성 비용 [마스킹됨]"
    assert len(store.detail(verdict.request_id)["analyses"]) == 2


def test_payload_hash_must_match_analysis(store):
    source = analysis()
    verdict = decision(source)
    store.ingest_analysis(source)
    store.ingest_decision(verdict)
    wrong = transmission(source, verdict).model_copy(update={"payload_text_hash": "0" * 64})
    with pytest.raises(AuditConflict, match="payload_text_hash"):
        store.ingest_transmission(wrong)


def test_http_response_alone_does_not_confirm_delivery(store):
    source = analysis()
    verdict = decision(source)
    store.ingest_analysis(source)
    store.ingest_decision(verdict)
    store.ingest_transmission(transmission(source, verdict, verified=False))
    state = store.exposure_state(source.scope)
    assert state["confirmed"] == []
    assert len(state["uncertain"]) == 1
    assert "delivery_unknown" in state["issues"]


def test_unknown_resolves_only_with_verified_same_attempt(store):
    source = analysis()
    verdict = decision(source)
    store.ingest_analysis(source)
    store.ingest_decision(verdict)
    unknown = transmission(source, verdict, outcome="UPSTREAM_UNCONFIRMED", verified=False)
    store.ingest_transmission(unknown)
    with pytest.raises(AuditConflict):
        store.ingest_transmission(
            transmission(source, verdict, outcome="NOT_FORWARDED", attempt_id=unknown.attempt_id)
        )
    confirmed = transmission(source, verdict, attempt_id=unknown.attempt_id)
    store.ingest_transmission(confirmed)
    state = store.exposure_state(source.scope)
    assert len(state["confirmed"]) == 1
    assert state["uncertain"] == []
    with pytest.raises(AuditConflict, match="already_finalized"):
        store.ingest_transmission(
            transmission(
                source,
                verdict,
                outcome="UPSTREAM_UNCONFIRMED",
                verified=False,
                attempt_id=unknown.attempt_id,
            )
        )


@pytest.mark.parametrize(
    "field", ["organization_id", "principal_id", "session_id", "recipient_scope_id"]
)
def test_every_scope_component_is_isolated(store, field):
    source, _, _ = seed_allowed(store)
    foreign = source.scope.model_copy(update={field: "another-scope-component"})
    result = store.exposure_state(foreign)
    assert result["confirmed"] == result["uncertain"] == []
    assert "history_unverified" in result["issues"]


def test_failed_analysis_remains_an_explicit_gap(store):
    source = analysis(failed=True)
    verdict = decision(source)
    store.ingest_analysis(source)
    store.ingest_decision(verdict)
    store.ingest_transmission(transmission(source, verdict))
    state = store.exposure_state(source.scope)
    assert "analysis_failed" in state["issues"]
    assert state["coverage"] != "complete"
    assert store.overview()["analysis_gaps"] == 1


def test_persistence_and_idempotency_survive_restart(database_url):
    first = AdminStore(database_url, create_schema=True)
    source, verdict, event = seed_allowed(first)
    first.close()
    second = AdminStore(database_url)
    try:
        assert not second.ingest_analysis(source)["created"]
        assert not second.ingest_transmission(event)["created"]
        assert second.detail(verdict.request_id)["exposure"]["confirmed"] == 1
    finally:
        second.close()


def test_search_filter_pagination_and_metadata_only_list(store):
    source, _, _ = seed_allowed(store)
    blocked = analysis()
    store.ingest_analysis(blocked)
    store.ingest_decision(decision(blocked, "BLOCK"))
    assert store.list_requests(action="BLOCK")["total"] == 1
    assert store.list_requests(outcome="UPSTREAM_RESPONDED")["total"] == 1
    assert store.list_requests(q=str(source.result.input.context.request_id))["total"] == 1
    assert store.list_requests(q="%")["total"] == 0
    page = store.list_requests(limit=1, offset=1)
    assert page["total"] == 2 and len(page["items"]) == 1
    assert "result" not in page["items"][0]
    assert "text" not in page["items"][0]


def test_unknown_request_is_not_found(store):
    with pytest.raises(AuditNotFound):
        store.detail(uuid4())


@pytest.fixture
def client(store, database_url):
    app = create_app(database_url, TOKEN, demo=True)
    with TestClient(app) as instance:
        yield instance
    app.state.store.close()


def test_ingestion_requires_token_and_preserves_replay_status(client):
    source = analysis()
    body = source.model_dump_json()
    assert client.post("/internal/analyses", content=body).status_code == 401
    headers = {"X-Ingest-Token": TOKEN}
    assert client.post("/internal/analyses", content=body, headers=headers).status_code == 201
    assert client.post("/internal/analyses", content=body, headers=headers).status_code == 200
    assert client.get("/api/overview").json()["demo"] is True
    assert client.get("/api/overview").json()["total_requests"] == 1


def test_untrusted_origin_and_host_are_rejected(client):
    assert (
        client.get("/api/overview", headers={"Origin": "https://foreign.invalid"}).status_code
        == 403
    )
    assert client.get("/api/overview", headers={"Host": "foreign.invalid"}).status_code == 400
    assert client.get("/api/overview", headers={"Origin": "http://testserver"}).status_code == 200


def test_api_validation_never_echoes_submitted_input(client):
    response = client.post(
        "/internal/analyses",
        json={"secret": "synthetic-sensitive-marker"},
        headers={"X-Ingest-Token": TOKEN},
    )
    assert response.status_code == 422
    assert "synthetic-sensitive-marker" not in response.text
    assert client.get("/api/requests", params={"limit": 0}).status_code == 422
    assert client.get("/api/requests/not-a-uuid").status_code == 422


def test_scope_lookup_requires_complete_scope_and_token(client):
    assert client.get("/internal/exposure-state").status_code == 401
    assert (
        client.get("/internal/exposure-state", headers={"X-Ingest-Token": TOKEN}).status_code == 422
    )


def test_weak_ingestion_token_rejected(database_url):
    with pytest.raises(ValueError, match="24"):
        create_app(database_url, "weak")


def test_concurrent_replays_are_single_insert(store):
    source = analysis()
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(store.ingest_analysis, [source] * 3))
    assert sum(result["created"] for result in results) == 1
    assert store.overview()["total_requests"] == 1


def test_attempt_cannot_change_an_observed_hash(store):
    source = analysis()
    verdict = decision(source)
    store.ingest_analysis(source)
    store.ingest_decision(verdict)
    unknown = transmission(source, verdict, outcome="UPSTREAM_UNCONFIRMED", verified=False)
    unknown = unknown.model_copy(update={"payload_analysis_id": None})
    store.ingest_transmission(unknown)
    changed = unknown.model_copy(update={"event_id": uuid4(), "payload_text_hash": "f" * 64})
    with pytest.raises(AuditConflict, match="attempt_payload_hash_conflict"):
        store.ingest_transmission(changed)


def test_mismatched_actual_scope_stays_uncertain_and_cannot_be_rewritten(store):
    source = analysis()
    verdict = decision(source)
    store.ingest_analysis(source)
    store.ingest_decision(verdict)
    wrong_route = transmission(source, verdict, verified=False).model_copy(
        update={"actual_recipient_scope_id": "another-recipient"}
    )
    store.ingest_transmission(wrong_route)
    state = store.exposure_state(source.scope)
    assert state["confirmed"] == []
    assert len(state["uncertain"]) == 1
    assert "route_mismatch" in state["issues"]
    with pytest.raises(AuditConflict, match="attempt_recipient_conflict"):
        store.ingest_transmission(transmission(source, verdict, attempt_id=wrong_route.attempt_id))
    with pytest.raises(AuditConflict, match="verified_recipient_scope_mismatch"):
        store.ingest_transmission(
            wrong_route.model_copy(update={"event_id": uuid4(), "verified_delivery": True})
        )


def test_alembic_roundtrip_matches_schema(database_url, monkeypatch):
    monkeypatch.setenv("N2SF_ADMIN_DATABASE_URL", database_url)
    config = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    command.upgrade(config, "0001_administrative_audit")
    migrated = AdminStore(database_url)
    try:
        source, original_decision, event = seed_allowed(migrated)
        command.upgrade(config, "head")
        detail = migrated.detail(source.result.input.context.request_id)
        assert detail["analyses"][0]["classifications"] == []
        assert detail["decisions"][0]["decision_id"] == str(original_decision.decision_id)
        assert detail["transmission_events"][0]["event_id"] == str(event.event_id)
        assert migrated.ingest_classification(classify(source.result, audit_policy()))["created"]
        with migrated.engine.connect() as connection:
            assert (
                compare_metadata(MigrationContext.configure(connection), AdminBase.metadata) == []
            )
        assert migrated.overview()["total_requests"] == 1
    finally:
        migrated.close()
    command.downgrade(config, "base")
    command.upgrade(config, "head")
    empty = AdminStore(database_url)
    try:
        assert empty.overview()["total_requests"] == 0
    finally:
        empty.close()


def test_mixed_offsets_preserve_instant_latest_decision_and_replay(store):
    earlier_kst = datetime.fromisoformat("2026-12-01T16:00:00+09:00")
    earlier_utc = datetime.fromisoformat("2026-12-01T07:00:00+00:00")
    later_utc = datetime.fromisoformat("2026-12-01T08:00:00+00:00")
    source = analysis()
    context = source.result.input.context.model_copy(update={"received_at": earlier_kst})
    source = source.model_copy(
        update={
            "result": source.result.model_copy(
                update={"input": source.result.input.model_copy(update={"context": context})}
            )
        }
    )
    store.ingest_analysis(source)
    earlier = decision(source).model_copy(update={"created_at": earlier_kst})
    later = decision(source, "BLOCK").model_copy(update={"created_at": later_utc})
    # Arrival order must not override chronological policy decision order.
    store.ingest_decision(later)
    store.ingest_decision(earlier)
    event = transmission(source, earlier).model_copy(update={"observed_at": earlier_kst})
    store.ingest_transmission(event)
    detail = store.detail(earlier.request_id)
    assert detail["request"]["created_at"] == earlier_utc.isoformat()
    assert [row["decision_id"] for row in detail["decisions"]] == [
        str(earlier.decision_id),
        str(later.decision_id),
    ]
    assert detail["decisions"][0]["created_at"] == earlier_utc.isoformat()
    assert detail["transmission_events"][0]["observed_at"] == earlier_utc.isoformat()
    assert store.list_requests()["items"][0]["action"] == "BLOCK"
    assert store.overview()["decisions"]["BLOCK"] == 1
    assert not store.ingest_decision(earlier.model_copy(update={"created_at": earlier_utc}))[
        "created"
    ]
    assert not store.ingest_transmission(event.model_copy(update={"observed_at": earlier_utc}))[
        "created"
    ]


def audit_policy(version="1"):
    return ClassificationPolicy(
        policy_id="test-classifier",
        version=version,
        organization_id="synthetic-org",
        public_approvals=(PublicApproval(rule_id="notice", text="공개 문서"),),
        statement_rules=(
            StatementRule(rule_id="budget", predicate="budget", grade=SecurityGrade.S),
        ),
    )


def test_classification_ingestion_identity_versions_and_source_bindings(client):
    source = analysis()
    result = classify(source.result, audit_policy())
    headers = {"X-Ingest-Token": TOKEN}
    body = result.model_dump(mode="json")
    route = "/internal/classifications"
    assert client.post(route, json=body).status_code == 401
    assert client.post(route, json=body, headers=headers).status_code == 404
    assert (
        client.post(
            "/internal/analyses", content=source.model_dump_json(), headers=headers
        ).status_code
        == 201
    )
    assert client.post(route, json=body, headers=headers).status_code == 201
    assert client.post(route, json=body, headers=headers).status_code == 200
    assert (
        client.post(route, json=body | {"review_required": True}, headers=headers).status_code
        == 409
    )
    newer = classify(source.result, audit_policy("2"))
    assert client.post(route, content=newer.model_dump_json(), headers=headers).status_code == 201
    foreign = analysis()
    assert (
        client.post(
            "/internal/analyses", content=foreign.model_dump_json(), headers=headers
        ).status_code
        == 201
    )
    cross_analysis = body | {"analysis_id": str(foreign.result.metadata.analysis_id)}
    assert client.post(route, json=cross_analysis, headers=headers).status_code == 409
    detail = client.get(f"/api/requests/{source.result.input.context.request_id}").json()
    assert detail["analyses"][0]["classifications"] == [body, newer.model_dump(mode="json")]
    assert detail["decisions"] == [] and detail["transmission_events"] == []
    other = client.get(f"/api/requests/{foreign.result.input.context.request_id}").json()
    assert other["analyses"][0]["classifications"] == []


def test_classify_on_ingest_replays_legacy_analyses_and_binds_masked_results(database_url):
    original = analysis()
    masked = analysis(
        request_id=original.result.input.context.request_id, value="[가림]", variant="masked"
    )
    legacy = AdminStore(database_url, create_schema=True)
    legacy.ingest_analysis(original)
    legacy.close()
    app = create_app(database_url, TOKEN, classification_policy=audit_policy())
    headers = {"X-Ingest-Token": TOKEN}
    try:
        with TestClient(app) as client:
            for source, expected_status in [(original, 200), (masked, 201), (masked, 200)]:
                response = client.post(
                    "/internal/analyses", content=source.model_dump_json(), headers=headers
                )
                assert response.status_code == expected_status
            detail = client.get(f"/api/requests/{original.result.input.context.request_id}").json()
            by_variant = {row["variant"]: row["classifications"] for row in detail["analyses"]}
            assert by_variant["original"] == [
                classify(original.result, audit_policy()).model_dump(mode="json")
            ]
            assert by_variant["original"][0]["recommended_grade"] == "O"
            assert by_variant["masked"] == [
                classify(masked.result, audit_policy()).model_dump(mode="json")
            ]
            assert by_variant["masked"][0]["recommended_grade"] is None
            assert by_variant["masked"][0]["review_required"] is True
            assert detail["decisions"] == detail["transmission_events"] == []
    finally:
        app.state.store.close()


def test_bound_classification_rejects_forged_statement_and_out_of_bounds_spans(store):
    source = analysis(value="합성 사업 예산은 100원")
    data = source.model_dump(mode="json")
    entity_id, statement_id = str(uuid4()), str(uuid4())
    data["result"]["entities"] = [{"entity_id": entity_id, "entity_type": "project"}]
    span = {
        "input_id": str(source.result.input.input_id),
        "start": 0,
        "end": len(source.result.input.text),
    }
    data["result"]["statements"] = [
        {
            "statement_id": statement_id,
            "subject": {"kind": "entity", "entity_id": entity_id},
            "predicate": "budget",
            "object": {"kind": "literal", "datatype": "integer", "value": 100},
            "polarity": "positive",
            "certainty": "certain",
            "is_hypothetical": False,
            "origin": "extracted",
            "source_spans": [span],
        }
    ]
    source = AnalysisIngest.model_validate_json(json.dumps(data))
    store.ingest_analysis(source)
    result = classify(source.result, audit_policy())
    payload = result.model_dump(mode="json")
    assert result.recommended_grade is SecurityGrade.S
    for changes in [
        {"statement_id": str(uuid4())},
        {"source_spans": [span | {"start": 1}]},
        {"source_spans": [span | {"end": span["end"] + 1}]},
    ]:
        changed = payload | {"evidence": [payload["evidence"][0] | changes]}
        with pytest.raises(AuditConflict):
            store.ingest_classification(type(result).model_validate_json(json.dumps(changed)))
    assert store.ingest_classification(result)["created"]


def test_classification_rejects_mismatched_status_and_retains_failed_gap(store):
    source = analysis(failed=True)
    store.ingest_analysis(source)
    result = classify(source.result, audit_policy())
    assert result.review_required and result.recommended_grade is None
    assert ClassificationReason.ANALYSIS_INCOMPLETE in result.reason_codes
    with pytest.raises(AuditConflict, match="analysis_mismatch"):
        store.ingest_classification(
            result.model_copy(update={"analysis_status": AnalysisStatus.SUCCESS})
        )
    assert store.ingest_classification(result)["created"]
    assert store.overview()["analysis_gaps"] == 1
