from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier
from uuid import UUID, uuid4, uuid5

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from schemas.decisions import (
    AggregationResult,
    BoundAnalysis,
    Classification,
    CombinationRisk,
    RequestContext,
)
from security_engine.api.admin import create_app as create_admin_app
from security_engine.api.admin_models import AnalysisIngest, BrowserObservation, TransmissionIngest
from security_engine.api.difc_audit import (
    admin_decision_id,
    admin_request_id,
    create_audited_difc_app,
)
from security_engine.api.difc_demo import (
    DEMO_CODE,
    DEMO_CONVERSATION,
    DEMO_DESTINATION,
    DEMO_TRIPLE,
    DEMO_TRIPLE_MASKED,
    analyze_demo_body,
    resolve_demo_context,
)
from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    InputContext,
    InputData,
    InputDirection,
    ScopeKey,
)
from security_engine.storage.admin import AdminStore, AuditConflict
from security_engine.storage.admin_db import DifcMaskAttempt

DEST = "http://127.0.0.1:18000/chat"
SCOPE = ScopeKey(
    organization_id="test-org",
    principal_id="test-actor",
    session_id="test-session",
    recipient_scope_id="test-local-recipient",
)


def test_demo_mask_is_visible_through_admin_api(tmp_path):
    url = f"sqlite:///{(tmp_path / 'shared.db').as_posix()}"
    writer = AdminStore(url, create_schema=True)
    admin = create_admin_app(url, uuid4().hex)
    difc = create_audited_difc_app(
        writer, resolve_context=resolve_demo_context, analyze=analyze_demo_body
    )
    rid = uuid4()
    wire = dict(
        request_id=rid.hex,
        destination=DEMO_DESTINATION,
        conversation_id=DEMO_CONVERSATION,
        prompt=DEMO_CODE,
    )
    try:
        with TestClient(difc) as policy, TestClient(admin) as dashboard:
            response = policy.post("/decisions", json=wire)
            assert response.status_code == 200
            assert response.json() == {
                "action": "MASK",
                "reason_code": "replacement_approved",
                "masked_prompt": "공유 코드 [마스킹됨]",
            }
            assert policy.post("/decisions", json=wire).status_code == 200
            detail = dashboard.get(f"/api/requests/{rid}").json()
            (row,) = detail["decisions"]
            analyses = {a["variant"]: a for a in detail["analyses"]}
            assert row["difc"]["original_analysis_id"] == analyses["original"]["analysis_id"]
            assert row["analysis_id"] == analyses["masked"]["analysis_id"]
            assert analyses["masked"]["result"]["input"]["text"] == response.json()["masked_prompt"]
            assert detail["transmission_events"] == []
            listing = dashboard.get("/api/requests", params={"q": str(rid)}).json()
            assert listing["total"] == 1
            assert listing["items"][0]["transmission_status"] == "PENDING"
    finally:
        writer.close()
        admin.state.store.close()


@pytest.fixture
def store(tmp_path):
    db = AdminStore(f"sqlite:///{(tmp_path / 'difc.db').as_posix()}", create_schema=True)
    try:
        yield db
    finally:
        db.close()


def triple_request(rid):
    return {
        "request_id": str(rid),
        "conversation_id": DEMO_CONVERSATION,
        "destination": DEMO_DESTINATION,
        "prompt": DEMO_TRIPLE,
    }


def test_concurrent_three_pass_mask_replays_across_restart_and_binds_final_payload(tmp_path):
    rid = uuid4()
    db_url = f"sqlite:///{(tmp_path / 'restart.db').as_posix()}"
    wire = triple_request(rid)
    expected = {
        "action": "MASK",
        "reason_code": "replacement_approved",
        "masked_prompt": DEMO_TRIPLE_MASKED,
    }
    for create_schema in (True, False):
        store = AdminStore(db_url, create_schema=create_schema)
        try:
            app = create_audited_difc_app(
                store, resolve_context=resolve_demo_context, analyze=analyze_demo_body
            )
            with TestClient(app) as api, ThreadPoolExecutor(max_workers=2) as callers:
                responses = [callers.submit(api.post, "/decisions", json=wire) for _ in range(2)]
                for future in responses:
                    response = future.result()
                    assert response.status_code == 200, response.text
                    assert response.json() == expected
            detail = store.detail(rid)
            (decision,) = detail["decisions"]
            versions = decision["difc"]["body_versions"]
            assert [body["body_version"] for body in versions] == [1, 2, 3, 4]
            assert [body["effective_grade"] for body in versions] == ["S", "S", "S", "O"]
            assert decision["difc"]["original_analysis_id"] == versions[0]["analysis_id"]
            assert decision["analysis_id"] == versions[-1]["analysis_id"]
            analyses = {row["analysis_id"]: row for row in detail["analyses"]}
            assert len(analyses) == 4
            assert [analyses[b["analysis_id"]]["result"]["input"]["text"] for b in versions] == [
                DEMO_TRIPLE,
                "공유 코드 [마스킹됨] BETA-2222 GAMMA-3333",
                "공유 코드 [마스킹됨] [마스킹됨] GAMMA-3333",
                DEMO_TRIPLE_MASKED,
            ]
            with store.sessions() as db:
                assert db.scalars(
                    select(DifcMaskAttempt.ordinal)
                    .where(DifcMaskAttempt.request_id == str(rid))
                    .order_by(DifcMaskAttempt.ordinal)
                ).all() == [1, 2, 3]
            assert detail["transmission_events"] == []
            if not create_schema:
                event = TransmissionIngest(
                    event_id=uuid4(),
                    attempt_id=uuid4(),
                    request_id=rid,
                    decision_id=UUID(decision["decision_id"]),
                    outcome="UPSTREAM_RESPONDED",
                    observed_at=datetime.now(UTC),
                    upstream_status=200,
                    payload_analysis_id=UUID(versions[2]["analysis_id"]),
                )
                with pytest.raises(AuditConflict, match="mask_requires_final_payload_decision"):
                    store.ingest_transmission(event)
                store.ingest_transmission(
                    event.model_copy(
                        update={"payload_analysis_id": UUID(versions[3]["analysis_id"])}
                    )
                )
                assert len(store.detail(rid)["transmission_events"]) == 1
        finally:
            store.close()


@pytest.mark.parametrize("failure", ["still_sensitive", "missing", "invalid_snapshot"])
def test_late_hold_preserves_actual_versions_without_inventing_final_evidence(store, failure):
    rid = uuid4()

    def analyzer(request, version, prompt):
        bound, snapshot = analyze_demo_body(request, version, prompt)
        if version < 4:
            return bound, snapshot
        if failure == "missing":
            return None
        if failure == "invalid_snapshot":
            _, snapshot = analyze_demo_body(request, 1, DEMO_TRIPLE)
            return bound, snapshot
        result = bound.result.model_copy(
            update={
                "classification": Classification(original_grade="O", effective_grade="S"),
                "combination_risk": CombinationRisk(detected=True),
            }
        )
        return bound.model_copy(update={"result": result, "mask_targets": ("more",)}), snapshot

    app = create_audited_difc_app(store, resolve_context=resolve_demo_context, analyze=analyzer)
    with TestClient(app) as http:
        reason = (
            "mask_attempt_limit_reached" if failure == "still_sensitive" else "analysis_unavailable"
        )
        for _ in range(2):
            assert http.post("/decisions", json=triple_request(rid)).json() == {
                "action": "HOLD",
                "reason_code": reason,
            }
    detail = store.detail(rid)
    row = detail["decisions"][0]
    versions = row["difc"]["body_versions"]
    assert [b["body_version"] for b in versions] == [1, 2, 3, 4]
    ids = {a["analysis_id"] for a in detail["analyses"]}
    assert ids == {b["analysis_id"] for b in versions if b["analysis_id"]}
    assert versions[-1]["analysis_id"] == row["analysis_id"]
    if failure == "still_sensitive":
        assert len(ids) == 4
        assert versions[-1]["effective_grade"] == "S"
    else:
        assert len(ids) == 3
        assert versions[-1] == {
            "body_version": 4,
            "analysis_id": None,
            "original_grade": None,
            "effective_grade": None,
        }
    assert detail["transmission_events"] == []


def test_reserved_attempts_survive_a_failed_audit_commit_and_require_identical_proof(
    store, monkeypatch
):
    rid = uuid4()
    change_evidence = False

    def analyzer(request, version, prompt):
        bound, snapshot = analyze_demo_body(request, version, prompt)
        if change_evidence and version == 2:
            risk = bound.result.combination_risk.model_copy(update={"reason": "different basis"})
            bound = bound.model_copy(
                update={"result": bound.result.model_copy(update={"combination_risk": risk})}
            )
        return bound, snapshot

    def unavailable(**kwargs):
        raise OSError("unavailable")

    app = create_audited_difc_app(store, resolve_context=resolve_demo_context, analyze=analyzer)
    with TestClient(app) as http:
        wire = triple_request(rid)
        with monkeypatch.context() as patch:
            patch.setattr(store, "record_difc_decision", unavailable)
            assert http.post("/decisions", json=wire).status_code == 503
        assert store.list_requests()["total"] == 0
        change_evidence = True
        assert http.post("/decisions", json=wire).status_code == 503
        assert store.list_requests()["total"] == 0
        change_evidence = False
        assert http.post("/decisions", json=wire).json()["masked_prompt"] == DEMO_TRIPLE_MASKED
        committed = store.detail(rid)
        change_evidence = True
        assert http.post("/decisions", json=wire).status_code == 503
        assert store.detail(rid) == committed


def test_unavailable_mask_attempt_store_holds_before_transform(store, monkeypatch):
    rid = uuid4()

    def unavailable(*args):
        raise OSError("unavailable")

    monkeypatch.setattr(store, "reserve_difc_mask_attempt", unavailable)
    app = create_audited_difc_app(
        store, resolve_context=resolve_demo_context, analyze=analyze_demo_body
    )
    with TestClient(app) as http:
        assert http.post("/decisions", json=triple_request(rid)).json() == {
            "action": "HOLD",
            "reason_code": "mask_attempt_store_unavailable",
        }
    detail = store.detail(rid)
    assert len(detail["analyses"]) == 1
    assert len(detail["decisions"][0]["difc"]["body_versions"]) == 1


def test_pre_upgrade_approved_receipt_keeps_its_original_replay_and_version_evidence(
    store, monkeypatch
):
    rid = uuid4()
    app = create_audited_difc_app(
        store, resolve_context=resolve_demo_context, analyze=analyze_demo_body
    )
    wire = {**triple_request(rid), "prompt": DEMO_CODE}
    save = store.record_difc_decision

    def legacy_save(*, body_versions, reservation_proofs, **old_arguments):
        save(**old_arguments)

    with TestClient(app) as http:
        # The old adapter saved only original/final evidence and no reservation rows.
        with monkeypatch.context() as patch:
            patch.setattr(store, "reserve_difc_mask_attempt", lambda *args: 1)
            patch.setattr(store, "record_difc_decision", legacy_save)
            before = http.post("/decisions", json=wire).json()
        assert before["action"] == "MASK"
        assert http.post("/decisions", json=wire).json() == before
        assert http.post("/decisions", json=triple_request(rid)).status_code == 503
    detail = store.detail(rid)
    assert [body["body_version"] for body in detail["decisions"][0]["difc"]["body_versions"]] == [
        1,
        2,
    ]
    assert len(detail["analyses"]) == 2


def resolve(request):
    return RequestContext(
        request_id=request.request_id,
        principal_id=SCOPE.principal_id,
        session_id=SCOPE.session_id,
        conversation_id=request.conversation_id,
        permissions=frozenset({"external_llm.send"}),
    )


def analyze(request, version, prompt):
    rid = admin_request_id(request.request_id)
    aid = uuid5(rid, f"analysis-{version}")
    original = "C" if prompt == "restricted" else "O"
    effective = "S" if "TEST-CODE" in prompt else original
    result = AggregationResult.model_validate(
        {
            "schema_version": "0.1",
            "request_id": request.request_id,
            "analysis_id": str(aid),
            "principal_id": SCOPE.principal_id,
            "session_id": SCOPE.session_id,
            "destination_id": "external-llm",
            "direction": "input",
            "analysis_status": "success",
            "classification": {"original_grade": original, "effective_grade": effective},
            "combination_risk": {"detected": effective != original},
        }
    )
    bound = BoundAnalysis(
        body_version=version,
        prompt=prompt,
        result=result,
        mask_targets=("TEST-CODE",) if effective == "S" else (),
    )
    stored = AnalysisIngest(
        scope=SCOPE,
        variant="original" if version == 1 else "masked",
        result=AnalysisResult(
            input=InputData(
                input_id=uuid5(rid, f"input-{version}"),
                text=prompt,
                context=InputContext(
                    request_id=rid,
                    principal_id=SCOPE.principal_id,
                    session_id=SCOPE.session_id,
                    organization_id=SCOPE.organization_id,
                    destination_id="external-llm",
                    direction=InputDirection.INPUT,
                    received_at=datetime(2026, 12, 1, tzinfo=UTC),
                ),
            ),
            metadata=AnalysisMetadata(analysis_id=aid, analyzer="fixture"),
            status=AnalysisStatus.SUCCESS,
        ),
    )
    return bound, stored


def submit(client, rid, prompt, destination=DEST):
    return client.post(
        "/decisions", json={"request_id": rid, "destination": destination, "prompt": prompt}
    )


def test_mask_is_bound_to_replacement_and_duplicate_is_idempotent(store):
    rid = uuid4().hex  # Proxy B's wire format.
    with TestClient(
        create_audited_difc_app(store, resolve_context=resolve, analyze=analyze)
    ) as http:
        expected = {
            "action": "MASK",
            "reason_code": "replacement_approved",
            "masked_prompt": "code [마스킹됨]",
        }
        assert submit(http, rid, "code TEST-CODE").json() == expected
        assert submit(http, rid, "code TEST-CODE").json() == expected
        assert submit(http, rid, "changed payload").status_code == 503
    detail = store.detail(UUID(rid))
    assert detail["request"]["request_id"] == str(UUID(rid))
    assert len(detail["decisions"]) == 1
    analyses = {row["variant"]: row for row in detail["analyses"]}
    decision = detail["decisions"][0]
    assert decision["decision_id"] == str(admin_decision_id(rid))
    assert decision["difc"]["original_analysis_id"] == analyses["original"]["analysis_id"]
    assert decision["analysis_id"] == analyses["masked"]["analysis_id"]
    assert decision["difc"]["replacement_effective_grade"] == "O"
    assert decision["effective_grade"] == "S"
    assert analyses["masked"]["result"]["input"]["text"] == expected["masked_prompt"]
    assert detail["transmission_events"] == []


@pytest.mark.parametrize(
    ("destination", "action", "reason"),
    [
        (DEST, "HOLD", "context_unverified"),
        ("https://unregistered.test/private", "BLOCK", "destination_denied"),
    ],
)
def test_pre_analysis_policy_decisions_have_no_snapshot(store, destination, action, reason):
    rid = "proxy-opaque-id"
    with TestClient(create_audited_difc_app(store)) as http:
        assert submit(http, rid, "untrusted content", destination).json() == {
            "action": action,
            "reason_code": reason,
        }
    detail = store.detail(admin_request_id(rid))
    assert detail["analyses"] == []
    assert detail["decisions"][0]["analysis_id"] is None
    assert "untrusted content" not in str(detail)
    assert "unregistered.test" not in str(detail)


@pytest.mark.parametrize(
    "destination,should_match",
    [
        ("https://gemini.google.com", True),
        ("https://unregistered.test", False),
    ],
)
def test_browser_evidence_joins_only_the_audited_destination(store, destination, should_match):
    rid = uuid4()
    observation = BrowserObservation(
        request_id=uuid4(),
        decision_request_id=rid,
        provider="gemini.google.com",
        reason="server_blocked",
        observed_at=datetime.now(UTC),
    )
    store.ingest_browser_observation(observation)
    with TestClient(create_audited_difc_app(store)) as http:
        result = submit(http, str(rid), "private input", destination)
        assert result.json() == {"action": "BLOCK", "reason_code": "destination_denied"}
    detail = store.detail(rid)
    assert detail["server_decision"]["source"] == "difc"
    assert detail["server_decision"]["reason_code"] == "destination_denied"
    assert detail["transmission_events"] == []
    assert "private input" not in str(detail)
    if should_match:
        assert store.list_requests()["total"] == 1
        assert store.detail(observation.request_id) == detail
        assert detail["browser_observations"][0]["observation_id"] == str(observation.request_id)
    else:
        assert store.list_requests()["total"] == 2
        assert detail["browser_observations"] == []
        assert store.detail(observation.request_id)["server_decision"] is None


def test_foreign_replacement_cannot_authorize_a_mask(store):
    def mix_requests(request, version, prompt):
        bound, snapshot = analyze(request, version, prompt)
        if version == 2:
            _, snapshot = analyze(
                request.model_copy(update={"request_id": "other"}), version, prompt
            )
        return bound, snapshot

    rid = "mask-check"
    with TestClient(
        create_audited_difc_app(store, resolve_context=resolve, analyze=mix_requests)
    ) as http:
        assert submit(http, rid, "code TEST-CODE").json() == {
            "action": "HOLD",
            "reason_code": "analysis_unavailable",
        }
    detail = store.detail(admin_request_id(rid))
    assert [row["variant"] for row in detail["analyses"]] == ["original"]
    decision = detail["decisions"][0]
    assert decision["difc"]["replacement_body_version"] == 2
    assert decision["analysis_id"] is None


def test_overlapping_decisions_have_independent_snapshots(store):
    barrier = Barrier(2, timeout=5)

    def overlap(request, version, prompt):
        barrier.wait()
        return analyze(request, version, prompt)

    with TestClient(
        create_audited_difc_app(store, resolve_context=resolve, analyze=overlap)
    ) as http:
        with ThreadPoolExecutor(max_workers=2) as pool:
            public = pool.submit(submit, http, "public-call", "public")
            restricted = pool.submit(submit, http, "restricted-call", "restricted")
            assert public.result().json()["action"] == "ALLOW"
            assert restricted.result().json()["action"] == "BLOCK"
    for rid, expected in (("public-call", "public"), ("restricted-call", "restricted")):
        detail = store.detail(admin_request_id(rid))
        assert detail["analyses"][0]["result"]["input"]["text"] == expected
        assert detail["decisions"][0]["analysis_id"] == detail["analyses"][0]["analysis_id"]


@pytest.mark.parametrize("changed", ["authority", "risk_evidence"])
def test_replay_cannot_replace_the_authority_or_proof_under_same_ids(store, changed):
    rid = "immutable-approval"
    updated = False

    def authority(request):
        verified = resolve(request)
        if updated and changed == "authority":
            verified = verified.model_copy(update={"permissions": verified.permissions | {"extra"}})
        return verified

    def evidence(request, version, prompt):
        bound, snapshot = analyze(request, version, prompt)
        if updated and changed == "risk_evidence":
            risk = bound.result.combination_risk.model_copy(update={"reason": "different basis"})
            result = bound.result.model_copy(update={"combination_risk": risk})
            bound = bound.model_copy(update={"result": result})
        return bound, snapshot

    with TestClient(
        create_audited_difc_app(store, resolve_context=authority, analyze=evidence)
    ) as http:
        assert submit(http, rid, "public").json()["action"] == "ALLOW"
        previous = store.detail(admin_request_id(rid))
        updated = True
        assert submit(http, rid, "public").status_code == 503
        assert store.detail(admin_request_id(rid)) == previous
