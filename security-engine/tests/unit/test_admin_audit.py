import hashlib
import json
import os
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine, text

from schemas.decisions import DecisionResponse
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
    PendingExposure,
    ScopeKey,
)
from security_engine.engines.aggregation.risk.ledger import pending_content_digest
from security_engine.engines.classification import (
    ClassificationPolicy,
    ClassificationReason,
    PublicApproval,
    SecurityGrade,
    StatementRule,
    classify,
)
from security_engine.storage.admin import (
    AdminStore,
    AuditConflict,
    AuditNotFound,
    admin_request_id,
    text_digest,
)
from security_engine.storage.admin_db import AdminBase, BrowserServerDecision, GeminiAnalysisRecord

NOW = datetime(2026, 12, 1, 9, tzinfo=UTC)
TOKEN = "synthetic-ingestion-token-for-tests-only"


def gemini_fixture_receipt(store, request_id, provider="gemini.google.com"):
    store.record_browser_server_decision(
        request_id=request_id,
        provider=provider,
        action="HOLD",
        reason_code="fixture_unrecognized",
        policy_id="fixture-v1",
        request_fingerprint=text_digest("synthetic-wire-fingerprint"),
    )


def test_gemini_evidence_shares_receipt_and_keeps_raw_input_out_of_audit(store):
    rid = uuid4()
    prompt = "테스트 공지 5318입니다."
    result = analysis(request_id=rid, value=prompt).result
    context = result.input.context.model_copy(update={"destination_id": "gemini.google.com"})
    result = result.model_copy(
        update={"input": result.input.model_copy(update={"context": context})}
    )
    classification = classify(
        result,
        ClassificationPolicy(
            policy_id="test",
            version="1",
            organization_id=context.organization_id,
            public_approvals=(PublicApproval(rule_id="approved-5318", text=prompt),),
        ),
    )
    gemini_fixture_receipt(store, rid)
    assert store.detail(rid)["gemini_analysis"] is None
    with ThreadPoolExecutor(max_workers=2) as pool:
        tokens = list(
            pool.map(lambda _: store.claim_gemini_analysis(rid, "qwen:test", prompt), range(2))
        )
    assert tokens.count(None) == 1
    token = next(token for token in tokens if token)
    assert store.detail(rid)["gemini_analysis"]["status"] == "pending"
    with pytest.raises(AuditConflict, match="gemini_input_conflict"):
        store.claim_gemini_analysis(rid, "qwen:test", prompt + "!")
    wrong_input = result.input.model_copy(update={"text": prompt + "!"})
    with pytest.raises(AuditConflict, match="gemini_analysis_mismatch"):
        store.finish_gemini_analysis(
            rid, token, result.model_copy(update={"input": wrong_input}), classification
        )
    store.finish_gemini_analysis(rid, token, result, classification)
    store.fail_gemini_analysis(rid, token, "analysis_timeout")
    assert store.claim_gemini_analysis(rid, "qwen:test", prompt) is None
    event = BrowserObservation(
        request_id=uuid4(),
        decision_request_id=rid,
        observed_at=NOW,
        provider="gemini.google.com",
        reason="server_held",
    )
    store.ingest_browser_observation(event)
    detail = store.detail(event.request_id)
    assert store.detail(rid) == detail
    assert store.list_requests()["total"] == 1
    assert detail["server_decision"]["action"] == "HOLD"
    assert detail["server_decision"]["source"] == "fixture"
    assert detail["analyses"] == []
    report = detail["gemini_analysis"]
    assert report["status"] == "completed"
    assert report["error_code"] is None
    assert report["classification"] == classification.model_dump(mode="json")
    assert report["classification"]["recommended_grade"] == "O"
    assert prompt not in json.dumps(detail, ensure_ascii=False)
    with store.sessions() as session:
        saved = session.get(GeminiAnalysisRecord, str(rid))
        assert prompt not in json.dumps(saved.evidence, ensure_ascii=False)
        assert saved.prompt_digest == text_digest(prompt)


def test_gemini_stale_or_failed_analysis_can_be_retried_without_late_overwrite(store):
    rid = uuid4()
    prompt = "같은 프롬프트"
    with pytest.raises(AuditConflict, match="gemini_receipt_required"):
        store.claim_gemini_analysis(rid, "qwen:test", prompt)
    foreign_id = uuid4()
    gemini_fixture_receipt(store, foreign_id, provider="claude.ai")
    with pytest.raises(AuditConflict, match="gemini_receipt_required"):
        store.claim_gemini_analysis(foreign_id, "qwen:test", prompt)
    gemini_fixture_receipt(store, rid)
    first = store.claim_gemini_analysis(rid, "qwen:test", prompt)
    store.fail_gemini_analysis(rid, first, "model_unavailable")
    assert store.detail(rid)["gemini_analysis"]["error_code"] == "model_unavailable"
    second = store.claim_gemini_analysis(rid, "qwen:test", prompt)
    assert second and second != first
    with store.sessions.begin() as session:
        session.get(GeminiAnalysisRecord, str(rid)).updated_at = datetime.now(UTC) - timedelta(
            minutes=6
        )
    assert store.detail(rid)["gemini_analysis"]["error_code"] == "analysis_interrupted"
    third = store.claim_gemini_analysis(rid, "qwen:test", prompt)
    assert third and third != second
    store.fail_gemini_analysis(rid, second, "analysis_timeout")
    assert store.detail(rid)["gemini_analysis"]["status"] == "pending"
    with pytest.raises(AuditConflict, match="unknown_analysis_failure"):
        store.fail_gemini_analysis(rid, third, prompt)
    store.fail_gemini_analysis(rid, third, "analysis_timeout")
    assert store.detail(rid)["gemini_analysis"]["error_code"] == "analysis_timeout"


@pytest.mark.parametrize("provider", ["chatgpt.com", "claude.ai", "gemini.google.com"])
def test_browser_qwen_enforcement_is_atomic_and_grants_a_reviewed_mask_only_once(store, provider):
    rid = uuid4()
    prompt = "가상🌙코드는 QA-819입니다."
    replacement = prompt.replace("QA-819", "[마스킹됨]")
    policy = ClassificationPolicy(
        policy_id="team-policy",
        version="1",
        organization_id="synthetic-org",
        public_approvals=(PublicApproval(rule_id="public-approval", text=prompt),),
    )

    def classified(value, host=provider):
        original = analysis(request_id=rid, value=value).result
        context = original.input.context.model_copy(update={"destination_id": host})
        updated = original.model_copy(
            update={"input": original.input.model_copy(update={"context": context})}
        )
        return updated, classify(updated, policy)

    result, classification = classified(prompt)
    rechecked, reclassified = classified(replacement)
    args = dict(
        request_id=rid,
        request_fingerprint=text_digest("test-wire"),
        provider=provider,
        prompt=prompt,
        prompt_digest=text_digest(prompt),
        model="qwen:test",
        analysis=result,
        classification=classification,
    )
    decision = DecisionResponse(
        action="MASK", masked_prompt=replacement, reason_code="qwen_combination_masked"
    )
    with pytest.raises(AuditConflict, match="unsupported_gemini_verdict"):
        store.record_gemini_enforcement(
            **args, response=DecisionResponse(action="ALLOW", reason_code="allow")
        )
    with pytest.raises(AuditConflict):
        store.record_gemini_enforcement(**args, response=decision)
    fingerprint = args["request_fingerprint"]
    assert (
        store.gemini_enforcement_replay(rid, fingerprint, prompt=prompt, provider=provider) is None
    )
    start = prompt.index("QA-819")
    review = dict(
        effective_grade="S",
        replacement_effective_grade="O",
        risk_analysis_ids=(str(result.metadata.analysis_id), str(rechecked.metadata.analysis_id)),
        mask_spans=((start, start + 6),),
        replacement_analysis=rechecked,
        replacement_classification=reclassified,
    )
    with pytest.raises(AuditConflict):
        store.record_gemini_enforcement(
            **args, **{**review, "mask_spans": ((0, 1),)}, response=decision
        )
    other = "claude.ai" if provider == "chatgpt.com" else "chatgpt.com"
    with pytest.raises(AuditConflict, match="gemini_analysis_mismatch"):
        store.record_gemini_enforcement(**{**args, "provider": other}, **review, response=decision)
    foreign, foreign_grade = classified(replacement, other)
    foreign_review = {
        **review,
        "replacement_analysis": foreign,
        "replacement_classification": foreign_grade,
        "risk_analysis_ids": (str(result.metadata.analysis_id), str(foreign.metadata.analysis_id)),
    }
    with pytest.raises(AuditConflict, match="gemini_analysis_mismatch"):
        store.record_gemini_enforcement(**args, **foreign_review, response=decision)
    with ThreadPoolExecutor(max_workers=2) as pool:
        decisions = list(
            pool.map(
                lambda _: store.record_gemini_enforcement(**args, **review, response=decision),
                range(2),
            )
        )
    already_used = DecisionResponse(action="HOLD", reason_code="qwen_fresh_request_required")
    assert decisions.count(decision) == decisions.count(already_used) == 1
    assert (
        store.gemini_enforcement_replay(rid, fingerprint, prompt=prompt, provider=provider)
        == already_used
    )
    with pytest.raises(AuditConflict):
        store.gemini_enforcement_replay(
            rid, text_digest("different wire"), prompt=prompt, provider=provider
        )
    with pytest.raises(AuditConflict):
        store.gemini_enforcement_replay(rid, fingerprint, prompt=prompt + "x", provider=provider)
    with pytest.raises(AuditConflict, match="identifier_content_conflict"):
        store.gemini_enforcement_replay(rid, fingerprint, prompt=prompt, provider=other)
    observation = BrowserObservation(
        request_id=uuid4(),
        decision_request_id=rid,
        observed_at=NOW,
        provider=provider,
        reason="server_masked",
    )
    store.ingest_browser_observation(observation)
    detail = store.detail(observation.request_id)
    assert detail["server_decision"]["source"] == "browser_qwen"
    assert detail["server_decision"]["provider"] == provider
    assert detail["server_decision"]["policy_id"] == "browser-qwen-egress-v1"
    assert not detail["transmission_events"]
    report = detail["qwen_analysis"]
    assert detail["gemini_analysis"] == (report if provider == "gemini.google.com" else None)
    assert report["classification"]["recommended_grade"] == "O"
    assert report["replacement_analysis"]["classification"]["recommended_grade"] is None
    assert report["combination_review"]["risk_analysis_ids"] == list(review["risk_analysis_ids"])
    assert "QA-819" not in json.dumps(detail, ensure_ascii=False)
    assert replacement not in json.dumps(detail, ensure_ascii=False)
    row = store.list_requests()["items"][0]
    assert row["source"] == "browser_qwen"
    assert (row["original_grade"], row["effective_grade"], row["analysis_status"]) == (
        "O",
        "S",
        "success",
    )
    assert row["browser_action"] == "MASK"
    assert store.console_rows(None, q=provider)[0]["combination_risk"]
    assert store.overview()["total_requests"] == 1
    foreign_event = observation.model_copy(update={"request_id": uuid4(), "provider": other})
    store.ingest_browser_observation(foreign_event)
    assert store.detail(foreign_event.request_id)["qwen_analysis"] is None
    assert len(store.detail(rid)["browser_observations"]) == 1
    with pytest.raises(AuditConflict, match="request_source_conflict"):
        store.ingest_analysis(analysis(request_id=rid))


def test_gemini_enforcement_failed_analysis_only_authorizes_hold(store):
    rid = uuid4()
    args = dict(
        request_id=rid,
        request_fingerprint=text_digest("wire"),
        prompt_digest=text_digest("합성값"),
        model="qwen:test",
        error_code="model_unavailable",
    )
    with pytest.raises(AuditConflict):
        store.record_gemini_enforcement(
            **args, response=DecisionResponse(action="ALLOW", reason_code="fail")
        )
    response = DecisionResponse(action="HOLD", reason_code="fail")
    with pytest.raises(AuditConflict, match="invalid_browser_provider"):
        store.record_gemini_enforcement(**args, response=response, provider="unknown.test")
    with pytest.raises(AuditConflict, match="invalid_browser_provider"):
        store.gemini_enforcement_replay(rid, args["request_fingerprint"], provider="unknown.test")
    assert store.record_gemini_enforcement(**args, response=response) == response
    detail = store.detail(rid)
    assert detail["gemini_analysis"]["error_code"] == "model_unavailable"
    assert detail["server_decision"]["action"] == "HOLD"
    assert store.list_requests()["items"][0]["analysis_status"] == "failed"
    # Existing databases keep the old source, policy and table; no migration is required.
    with store.sessions.begin() as session:
        receipt = session.get(BrowserServerDecision, str(rid))
        receipt.source, receipt.policy_id = "gemini_qwen", "gemini-qwen-egress-v1"
    historic = store.console_detail(rid)
    assert historic["server_decision"]["source"] == "gemini_qwen"
    assert historic["qwen_analysis"] == historic["gemini_analysis"] == detail["qwen_analysis"]
    assert store.console_rows(None, q="gemini.google.com")[0]["analysis_status"] == "failed"
    assert store.gemini_enforcement_replay(rid, args["request_fingerprint"]) == response
    with pytest.raises(AuditConflict):
        gemini_fixture_receipt(store, rid)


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


@pytest.mark.parametrize("browser_first", [True, False])
def test_server_and_browser_share_one_request_in_either_order(store, browser_first):
    rid = uuid4()
    verdict = dict(
        request_id=rid,
        provider="gemini.google.com",
        action="MASK",
        reason_code="fixture_mask",
        policy_id="fixture-v1",
        request_fingerprint=text_digest("example"),
    )
    event = BrowserObservation(
        request_id=uuid4(),
        decision_request_id=rid,
        observed_at=NOW,
        provider="gemini.google.com",
        reason="draft_changed",
    )
    if browser_first:
        store.ingest_browser_observation(event)
        assert store.list_requests(q=str(rid))["items"][0]["request_id"] == str(event.request_id)
        assert store.detail(event.request_id)["server_decision"] is None
        store.record_browser_server_decision(**verdict)
    else:
        store.record_browser_server_decision(**verdict)
        assert store.list_requests(outcome="PENDING")["total"] == 1
        assert store.detail(rid)["browser_observations"] == []
        store.ingest_browser_observation(event)

    assert not store.ingest_browser_observation(event)["created"]
    assert not store.record_browser_server_decision(**verdict)["created"]
    for search in (str(event.request_id), str(rid), "gemini"):
        page = store.list_requests(q=search, action="MASK", outcome="BROWSER_ONLY", limit=1)
        assert page["total"] == 1
        row = page["items"][0]
        assert (row["request_id"], row["source"], row["action"]) == (str(rid), "fixture", "MASK")
        assert (row["browser_observation_id"], row["browser_action"], row["browser_reason"]) == (
            str(event.request_id),
            "HOLD",
            "draft_changed",
        )
    report = store.detail(rid)
    assert store.detail(event.request_id) == report
    assert report["server_decision"]["source"] == "fixture"
    assert report["server_decision"]["reason_code"] == "fixture_mask"
    assert report["browser_observations"] == [
        {
            "observation_id": str(event.request_id),
            "decision_request_id": str(rid),
            "provider": event.provider,
            "observed_at": NOW.isoformat(),
            "action": "HOLD",
            "reason": event.reason,
        }
    ]
    assert report["transmission_events"] == report["decisions"] == []
    assert report["exposure"]["confirmed"] == 0
    assert (
        store.overview()["total_requests"] == store.overview()["transmissions"]["BROWSER_ONLY"] == 1
    )
    assert store.overview()["decisions"]["MASK"] == 1
    assert store.overview()["analysis_gaps"] == 0
    with pytest.raises(AuditConflict):
        store.ingest_browser_observation(event.model_copy(update={"decision_request_id": uuid4()}))
    with pytest.raises(AuditConflict):
        store.record_browser_server_decision(**{**verdict, "action": "ALLOW"})
    with pytest.raises(AuditConflict):
        store.ingest_analysis(analysis(request_id=rid))

    foreign = event.model_copy(update={"request_id": uuid4(), "provider": "claude.ai"})
    store.ingest_browser_observation(foreign)
    assert store.detail(foreign.request_id)["server_decision"] is None
    later = event.model_copy(
        update={
            "request_id": uuid4(),
            "observed_at": NOW + timedelta(seconds=1),
            "reason": "mask_unconfirmed",
        }
    )
    store.ingest_browser_observation(later)
    assert store.list_requests()["total"] == 2
    for obs in (event, later):
        page = store.list_requests(q=str(obs.request_id))
        assert page["total"] == 1
        assert page["items"][0]["browser_observation_id"] == str(later.request_id)
        assert len(store.detail(obs.request_id)["browser_observations"]) == 2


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


def difc_receipt(wire_id, *, action="HOLD", **values):
    return dict(
        decision_id=uuid4(),
        request_id=admin_request_id(wire_id),
        request_fingerprint=text_digest("demo-request"),
        destination_id="synthetic-llm",
        original_text_hash=text_digest("공개 문서"),
        original_analysis_id=None,
        replacement_analysis_id=None,
        replacement_text_hash=None,
        record=dict(
            request_id=wire_id,
            action=action,
            policy_id="difc-local-v1",
            reason_code="context_unverified" if action == "HOLD" else "replacement_approved",
            original_body_version=1,
            **values,
        ),
    )


def test_difc_unbound_replay_is_one_request_with_no_invented_analysis(store):
    arguments = difc_receipt("opaque-request-id")
    rid = arguments["request_id"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda _: store.record_difc_decision(**arguments), range(2)))
    history = store.detail(rid)
    assert history["source"] == "difc"
    assert history["request"]["principal_id"] is None and history["analyses"] == []
    decision = history["decisions"][0]
    assert decision["analysis_id"] is None
    assert decision["difc"]["request_id"] == "opaque-request-id"
    assert decision["reason_code"] == "context_unverified"
    assert history["transmission_events"] == []
    assert store.overview()["decisions"]["HOLD"] == 1
    assert store.list_requests(action="HOLD")["items"][0]["transmission_status"] == "PENDING"
    with pytest.raises(AuditConflict):
        store.record_difc_decision(**{**arguments, "request_fingerprint": text_digest("new input")})
    with pytest.raises(AuditConflict):
        store.ingest_browser_observation(
            BrowserObservation(
                request_id=rid, observed_at=NOW, provider="claude.ai", reason="restricted_key"
            )
        )
    with pytest.raises(AuditConflict):
        store.ingest_analysis(analysis(request_id=rid))
    for action in ("MASK", "ALLOW"):
        with pytest.raises(AuditConflict):
            store.record_difc_decision(**difc_receipt(str(uuid4()), action=action))


@pytest.mark.parametrize("action", ["HOLD", "BLOCK"])
def test_proxy_nonforward_for_unanalyzed_receipt_is_final_and_not_exposure(store, action):
    receipt = difc_receipt(str(uuid4()), action=action)
    rid = receipt["request_id"]
    provider = "claude.ai"
    store.record_difc_decision(**receipt, browser_provider=provider)
    browser = BrowserObservation(
        request_id=uuid4(),
        decision_request_id=rid,
        observed_at=NOW,
        provider=provider,
        reason="restricted_key",
    )
    store.ingest_browser_observation(browser)
    assert store.list_requests(outcome="BROWSER_ONLY")["total"] == 1
    event = TransmissionIngest(
        event_id=uuid4(),
        attempt_id=uuid4(),
        request_id=rid,
        observed_at=NOW,
        decision_id=receipt["decision_id"],
        outcome="NOT_FORWARDED",
    )
    for invalid_id in (None, uuid4()):
        with pytest.raises(AuditConflict, match="transmission_decision_request_mismatch"):
            store.ingest_transmission(event.model_copy(update={"decision_id": invalid_id}))
    with pytest.raises(AuditConflict, match="cannot_claim_forwarding"):
        store.ingest_transmission(event.model_copy(update={"outcome": "UPSTREAM_RESPONDED"}))
    for key, value in (
        ("actual_recipient_scope_id", "receiver"),
        ("payload_analysis_id", uuid4()),
        ("payload_text_hash", text_digest("payload")),
        ("upstream_status", 200),
        ("verified_delivery", True),
    ):
        with pytest.raises(ValidationError):
            store.ingest_transmission(event.model_copy(update={key: value}))
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(store.ingest_transmission, (event, event)))
    assert sum(result["created"] for result in results) == 1
    report = store.detail(rid)
    assert report == store.detail(browser.request_id)
    assert report["analyses"] == [] and report["request"]["recipient_scope_id"] is None
    assert report["exposure"]["confirmed"] == report["exposure"]["uncertain"] == 0
    assert report["transmission_events"] == [
        {**event.model_dump(mode="json"), "observed_at": NOW.isoformat()}
    ]
    assert store.overview()["transmissions"]["NOT_FORWARDED"] == 1
    assert store.list_requests(action=action, outcome="NOT_FORWARDED")["total"] == 1
    assert store.list_requests(outcome="BROWSER_ONLY")["total"] == 0
    with pytest.raises(AuditConflict, match="attempt_already_finalized"):
        store.ingest_transmission(event.model_copy(update={"event_id": uuid4()}))

    _, _, forwarded = seed_allowed(store)
    for first, second in ((event, forwarded), (forwarded, event)):
        with pytest.raises(AuditConflict, match="identifier_content_conflict"):
            store.ingest_transmission(first.model_copy(update={"event_id": second.event_id}))
        with pytest.raises(AuditConflict, match="attempt_identity_conflict"):
            store.ingest_transmission(
                first.model_copy(
                    update={
                        "event_id": uuid4(),
                        "attempt_id": second.attempt_id,
                    }
                )
            )


def test_difc_mask_validates_both_snapshots_atomically_and_binds_the_final_body(store):
    arguments = difc_receipt(
        str(uuid4()),
        action="MASK",
        original_grade="O",
        effective_grade="S",
        replacement_body_version=2,
        replacement_original_grade="O",
        replacement_effective_grade="O",
    )
    rid = arguments["request_id"]
    first = analysis(request_id=rid)
    masked = analysis(request_id=rid, variant="masked", value="[마스킹됨]")
    a1, a2 = first.result.metadata.analysis_id, masked.result.metadata.analysis_id
    arguments.update(
        original_analysis_id=a1,
        replacement_analysis_id=a2,
        replacement_text_hash=text_digest(masked.result.input.text),
        analyses=(first, masked),
        browser_provider="claude.ai",
    )
    with pytest.raises(AuditConflict):
        store.record_difc_decision(**{**arguments, "replacement_text_hash": text_digest("wrong")})
    assert store.list_requests()["total"] == 0
    store.record_difc_decision(**arguments)
    history = store.detail(rid)
    assert len(history["decisions"]) == 1
    decision = history["decisions"][0]
    assert decision["analysis_id"] == decision["difc"]["replacement_analysis_id"] == str(a2)
    assert decision["difc"]["original_analysis_id"] == str(a1)
    assert (decision["effective_grade"], decision["difc"]["replacement_effective_grade"]) == (
        "S",
        "O",
    )
    assert store.overview()["decisions"]["MASK"] == 1
    observed = BrowserObservation(
        request_id=uuid4(),
        decision_request_id=rid,
        observed_at=NOW,
        provider="claude.ai",
        reason="server_masked",
    )
    store.ingest_browser_observation(observed)
    assert store.list_requests()["items"][0]["transmission_status"] == "BROWSER_ONLY"
    store.ingest_transmission(
        TransmissionIngest(
            event_id=uuid4(),
            attempt_id=uuid4(),
            request_id=rid,
            decision_id=arguments["decision_id"],
            payload_analysis_id=a2,
            payload_text_hash=arguments["replacement_text_hash"],
            outcome="UPSTREAM_UNCONFIRMED",
            observed_at=NOW,
        )
    )
    assert store.list_requests()["items"][0]["transmission_status"] == "UPSTREAM_UNCONFIRMED"
    assert store.list_requests()["total"] == 1
    assert store.detail(observed.request_id)["exposure"]["uncertain"] == 1


def test_difc_failed_reanalysis_keeps_only_the_original_as_a_review_link(store):
    arguments = difc_receipt(str(uuid4()), replacement_body_version=2)
    first = analysis(request_id=arguments["request_id"])
    arguments.update(analyses=(first,), original_analysis_id=first.result.metadata.analysis_id)
    store.record_difc_decision(**arguments)
    decision = store.detail(arguments["request_id"])["decisions"][0]
    assert decision["analysis_id"] is None and decision["difc"]["replacement_analysis_id"] is None
    assert decision["difc"]["original_analysis_id"] == str(first.result.metadata.analysis_id)
    assert store.list_requests(action="HOLD")["total"] == 1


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
        command.upgrade(config, "0004_difc_decisions")
        legacy_decision = difc_receipt(str(uuid4()))
        migrated.record_difc_decision(**legacy_decision)
        old_observation = BrowserObservation(
            request_id=uuid4(),
            observed_at=NOW,
            provider="claude.ai",
            reason="shared_code",
        )
        migrated.ingest_browser_observation(old_observation)
        assert migrated.list_requests(q=str(old_observation.request_id))["total"] == 1
        command.upgrade(config, "0007_difc_not_forwarded")
        assert (
            migrated.detail(source.result.input.context.request_id)["analyses"][0][
                "risk_assessments"
            ]
            == []
        )
        command.upgrade(config, "head")
        old_detail = migrated.detail(old_observation.request_id)
        assert old_detail["server_decision"] is None
        assert old_detail["browser_observations"][0]["decision_request_id"] is None
        correlated = old_observation.model_copy(
            update={
                "request_id": uuid4(),
                "decision_request_id": legacy_decision["request_id"],
            }
        )
        migrated.ingest_browser_observation(correlated)
        assert migrated.detail(correlated.request_id)["server_decision"] is None
        assert migrated.overview()["total_requests"] == 4
        original_time = migrated.detail(legacy_decision["request_id"])["request"]["created_at"]
        with pytest.raises(AuditConflict):
            migrated.record_difc_decision(
                **{**legacy_decision, "request_fingerprint": text_digest("changed")},
                browser_provider=correlated.provider,
            )
        assert migrated.detail(correlated.request_id)["server_decision"] is None
        migrated.record_difc_decision(**legacy_decision, browser_provider=correlated.provider)
        assert (
            migrated.detail(correlated.request_id)["server_decision"]["created_at"] == original_time
        )
        detail = migrated.detail(source.result.input.context.request_id)
        assert detail["analyses"][0]["classifications"] == []
        assert detail["analyses"][0]["risk_assessments"] == []
        assert detail["decisions"][0]["decision_id"] == str(original_decision.decision_id)
        assert detail["transmission_events"][0]["event_id"] == str(event.event_id)
        assert migrated.ingest_classification(classify(source.result, audit_policy()))["created"]
        with migrated.engine.connect() as connection:
            assert (
                compare_metadata(MigrationContext.configure(connection), AdminBase.metadata) == []
            )
        assert migrated.overview()["total_requests"] == 3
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


def risk_packet(source):
    pending = PendingExposure(
        scope=source.scope,
        operation_id=uuid4(),
        event_id=uuid4(),
        observed_at=NOW,
        input=source.result.input,
        analysis=source.result,
    )
    scope = source.scope.model_dump(mode="json")
    version = {"identifier": "test", "version": 1}
    occurrence = {
        "kind": "current",
        "scope": scope,
        "operation_id": str(pending.operation_id),
        "event_id": str(pending.event_id),
        "input_id": str(source.result.input.input_id),
        "analysis_id": str(source.result.metadata.analysis_id),
    }
    digest = text_digest(source.result.input.text)
    extent = {
        "kind": "whole",
        "asset": {"asset": version, "content_digest": digest},
        "content_digest": digest,
    }
    return {
        "pending_observed_at": NOW.isoformat(),
        "result": {
            "assessment_id": str(uuid4()),
            "binding": {
                "business": {"taxonomy": version, "function_id": "test"},
                "boundary": {
                    "scope": scope,
                    "route": version | {"identifier": source.result.input.context.destination_id},
                },
                "current": occurrence,
                "current_digest": pending_content_digest(pending),
                "history": {"scope": scope, "epoch": str(uuid4()), "version": 0},
            },
            "policy": None,
            "evaluated_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(minutes=1)).isoformat(),
            "coverage": "partial",
            "classifications": [
                {"binding": {"extent": extent, "occurrence": occurrence}, "status": "unverified"}
            ],
        },
    }


def test_risk_assessment_authentication_body_version_replay_and_evidence_binding(client):
    source = analysis()
    rid = source.result.input.context.request_id
    masked = analysis(request_id=rid, variant="masked", value="가려진 문서")
    packet = risk_packet(masked)
    path = "/internal/risk-assessments"
    headers = {"X-Ingest-Token": TOKEN}

    def post(packet):
        return client.post(path, json=packet, headers=headers).status_code

    assert client.post(path, json=packet).status_code == 401
    assert post(packet) == 404
    for item in (source, masked):
        assert (
            client.post(
                "/internal/analyses", content=item.model_dump_json(), headers=headers
            ).status_code
            == 201
        )
    assert post(packet | {"pending_observed_at": (NOW - timedelta(seconds=1)).isoformat()}) == 409
    forged = deepcopy(packet)
    forged["result"]["binding"]["boundary"]["route"]["identifier"] = "another-route"
    assert post(forged) == 409
    forged = deepcopy(packet)
    forged["result"]["binding"]["current"]["input_id"] = str(source.result.input.input_id)
    assert post(forged) == 409
    forged = deepcopy(packet)
    forged["result"]["binding"]["current_digest"] = text_digest(source.result.input.text)
    assert post(forged) == 409
    forged = deepcopy(packet)
    for key in ("boundary", "history", "current"):
        forged["result"]["binding"][key]["scope"]["principal_id"] = "other-user"
    assert post(forged) == 409
    forged = deepcopy(packet)
    extent = forged["result"]["classifications"][0]["binding"]["extent"]
    extent["asset"]["content_digest"] = extent["content_digest"] = text_digest("다른 본문")
    assert post(forged) == 409
    forged = deepcopy(packet)
    extent = forged["result"]["classifications"][0]["binding"]["extent"]
    span = {
        "input_id": str(masked.result.input.input_id),
        "start": 0,
        "end": len(masked.result.input.text) + 1,
    }
    extent.update(kind="span", spans=[span])
    assert post(forged) == 409
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(post, [packet, packet])) == [200, 201]
    conflicting = deepcopy(packet)
    conflicting["result"]["coverage"] = "failed"
    assert post(conflicting) == 409
    later = deepcopy(packet)
    later["result"].update(
        assessment_id=str(uuid4()), evaluated_at=(NOW + timedelta(seconds=5)).isoformat()
    )
    assert post(later) == 201
    detail = client.get(f"/api/requests/{rid}").json()
    rows = {row["variant"]: row["risk_assessments"] for row in detail["analyses"]}
    assert rows["original"] == []
    assert [item["assessment_id"] for item in rows["masked"]] == [
        later["result"]["assessment_id"],
        packet["result"]["assessment_id"],
    ]
    assert (
        rows["masked"][1]["binding"]["current_digest"]
        == packet["result"]["binding"]["current_digest"]
    )
    assert detail["decisions"] == detail["transmission_events"] == []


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
