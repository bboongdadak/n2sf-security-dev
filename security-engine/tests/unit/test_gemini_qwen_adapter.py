import asyncio
import importlib
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from schemas.decisions import (
    AggregationResult,
    BoundAnalysis,
    Classification,
    CombinationRisk,
    RequestContext,
)
from security_engine.core.llm import OllamaClient


@pytest.fixture
def fixture(monkeypatch):
    monkeypatch.delenv("N2SF_BROWSER_COMBINATION_PROVIDER", raising=False)
    monkeypatch.delenv("N2SF_GEMINI_COMBINATION_PROVIDER", raising=False)
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    return importlib.import_module("serve_browser_decision_fixture")


def wire(prompt, provider="gemini.google.com"):
    return {"request_id": str(uuid4()), "destination": f"https://{provider}", "prompt": prompt}


class LocalModel:
    def __init__(self):
        self.sources = []
        self.status = 200
        self.output = {"entities": [], "attributes": [], "relations": []}
        self.started = Event()
        self.release = Event()
        self.release.set()

    async def serve(self, request):
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.40.19"})
        assert request.url.path == "/api/chat"
        payload = json.loads(request.content)
        self.sources.append(json.loads(payload["messages"][1]["content"])["source"])
        self.started.set()
        if not self.release.is_set():
            assert await asyncio.to_thread(self.release.wait, 5)
        return httpx.Response(
            self.status,
            json={
                "model": payload["model"],
                "done": True,
                "done_reason": "stop",
                "message": {"role": "assistant", "content": json.dumps(self.output)},
            },
        )


@pytest.fixture
def model(fixture, monkeypatch):
    stub = LocalModel()
    monkeypatch.setattr(
        fixture,
        "OllamaClient",
        lambda settings: OllamaClient(settings, transport=httpx.MockTransport(stub.serve)),
    )
    return stub


def test_cold_gpu_holds_without_queueing_a_prompt_then_checks_a_new_send(fixture, model, tmp_path):
    app = fixture.create_fixture_app(tmp_path / "warmup.db")
    state = SimpleNamespace(ready=False, error_code=None)
    first = wire("훈련용 -----BEGIN PRIVATE KEY-----")
    with TestClient(app, base_url="http://127.0.0.1:18001") as client:
        app.state.browser_analysis.warmup = state
        assert client.post("/decisions", json=first).json() == {
            "action": "HOLD",
            "reason_code": "qwen_model_warming",
        }
        assert (
            app.state.store.detail(first["request_id"])["qwen_analysis"]["error_code"]
            == "model_warming"
        )
        assert not model.started.is_set()
        state.ready = True
        next_send = wire(first["prompt"])
        assert client.post("/decisions", json=next_send).json()["action"] == "BLOCK"
        assert model.sources == [first["prompt"]]
        assert (
            app.state.store.detail(next_send["request_id"])["qwen_analysis"]["processing_ms"] >= 0
        )


def test_missing_enforcement_table_holds_even_when_fixture_would_mask(
    fixture, model, tmp_path, monkeypatch
):
    database = tmp_path / "external.db"
    monkeypatch.setenv("N2SF_ADMIN_DATABASE_URL", f"sqlite:///{database.as_posix()}")
    config = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    command.upgrade(config, "0008_risk_assessments")
    app = fixture.create_fixture_app()
    with TestClient(app, base_url="http://127.0.0.1:18001") as client:
        result = client.post("/decisions", json=wire("회의 코드 BLUE-1234"))
        assert result.json() == {"action": "HOLD", "reason_code": "qwen_audit_unavailable"}


@pytest.mark.parametrize("provider", ["gemini.google.com", "chatgpt.com", "claude.ai"])
def test_original_cso_enforcement_requires_real_call_and_persists_bound_evidence(
    fixture, model, tmp_path, provider
):
    database = tmp_path / "shared.db"
    app = fixture.create_fixture_app(database)
    restricted = wire("훈련 자료에서는 -----BEGIN PRIVATE KEY----- 표식을 다룹니다.", provider)
    public = wire("우리는 매주 금요일에 자체휴강 합니다.", provider)
    old_example = wire("공개 자료를 요약해 줘", provider)
    private_budget = wire("모의물결사업의 예산은 2만 원이다.", provider)
    with TestClient(app, base_url="http://127.0.0.1:18001") as client:

        def send(payload):
            reply = client.post("/decisions", json=payload)
            assert reply.status_code == 200
            return reply.json()

        assert send(restricted) == {"action": "BLOCK", "reason_code": "qwen_confidential"}
        detail = app.state.store.detail(restricted["request_id"])
        assert detail["server_decision"]["source"] == "browser_qwen"
        assert detail["server_decision"]["provider"] == provider
        assert detail["qwen_analysis"]["processing_ms"] >= 0
        rule = detail["qwen_analysis"]["classification"]["evidence"][0]
        assert rule["rule_id"] == "private-key-header"
        assert send(public) == {"action": "HOLD", "reason_code": "qwen_combination_unverified"}
        assert (
            app.state.store.detail(public["request_id"])["qwen_analysis"]["classification"][
                "recommended_grade"
            ]
            == "O"
        )
        assert send(old_example) == {
            "action": "HOLD",
            "reason_code": "qwen_classification_unresolved",
        }
        unknown = wire("공개 자료를 요약해 줘", "other.example")
        assert send(unknown) == {"action": "BLOCK", "reason_code": "destination_denied"}

        model.output = {
            "entities": [{"name": "모의물결사업", "type": "project"}],
            "attributes": [
                {
                    "subject": "모의물결사업",
                    "predicate": "budget",
                    "value": "2만 원",
                    "evidence": private_budget["prompt"],
                    "polarity": "positive",
                    "certainty": "certain",
                    "is_hypothetical": False,
                }
            ],
            "relations": [],
        }
        assert send(private_budget) == {"action": "BLOCK", "reason_code": "qwen_sensitive_blocked"}
        grade = app.state.store.detail(private_budget["request_id"])["qwen_analysis"][
            "classification"
        ]
        assert grade["recommended_grade"] == "S"
        assert grade["evidence"][0]["rule_id"] == "internal-project-budget"
        assert model.sources == [
            case["prompt"] for case in (restricted, public, old_example, private_budget)
        ]

        model.status = 404
        failed = wire("두 번째 -----BEGIN PRIVATE KEY-----", provider)
        assert send(failed) == {"action": "HOLD", "reason_code": "qwen_analysis_unavailable"}
        failure = app.state.store.detail(failed["request_id"])["qwen_analysis"]
        assert (failure["status"], failure["error_code"], failure["classification"]) == (
            "failed",
            "model_not_installed",
            None,
        )

    with sqlite3.connect(database) as saved:
        dump = "\n".join(saved.iterdump())
    for item in (restricted, public, old_example, private_budget, failed):
        assert item["prompt"] not in dump


def test_registered_examples_run_only_in_the_explicit_fixture_mode(fixture, model, tmp_path):
    app = fixture.create_fixture_app(tmp_path / "examples.db", browser_qwen=False)
    with TestClient(app, base_url="http://127.0.0.1:18001") as client:
        for provider in ("chatgpt.com", "claude.ai", "gemini.google.com"):
            request = wire("공개 자료를 요약해 줘", provider)
            assert client.post("/decisions", json=request).json() == {
                "action": "ALLOW",
                "reason_code": "fixture_public",
            }
            assert (
                app.state.store.detail(request["request_id"])["server_decision"]["source"]
                == "fixture"
            )
    assert not model.sources


def test_concurrent_duplicate_and_restart_replay_never_share_a_changed_body(
    fixture, model, tmp_path
):
    database = tmp_path / "retries.db"
    request = wire("훈련용 -----BEGIN PRIVATE KEY-----")
    model.release.clear()
    with (
        TestClient(
            fixture.create_fixture_app(database), base_url="http://127.0.0.1:18001"
        ) as client,
        ThreadPoolExecutor(max_workers=2) as workers,
    ):
        first = workers.submit(client.post, "/decisions", json=request)
        assert model.started.wait(5)
        second = workers.submit(client.post, "/decisions", json=request)
        try:
            assert (
                client.post("/decisions", json={**request, "prompt": "다른 원문"}).status_code
                == 409
            )
            assert (
                client.post(
                    "/decisions", json={**request, "destination": "https://claude.ai"}
                ).status_code
                == 409
            )
            assert not first.done()
        finally:
            model.release.set()
        assert (
            first.result().json()
            == second.result().json()
            == {"action": "BLOCK", "reason_code": "qwen_confidential"}
        )
    with TestClient(
        fixture.create_fixture_app(database), base_url="http://127.0.0.1:18001"
    ) as client:
        assert client.post("/decisions", json=request).json()["action"] == "BLOCK"
        assert (
            client.post("/decisions", json={**request, "conversation_id": "changed"}).status_code
            == 409
        )
        assert (
            client.post(
                "/decisions", json={**request, "destination": "https://chatgpt.com"}
            ).status_code
            == 409
        )
    assert model.sources == [request["prompt"]]


def test_failed_audit_write_prevents_browser_release(fixture, model, tmp_path, monkeypatch):
    app = fixture.create_fixture_app(tmp_path / "fail.db")
    with TestClient(app, base_url="http://127.0.0.1:18001") as client:

        def fail(**_kwargs):
            raise OperationalError("record", {}, RuntimeError())

        monkeypatch.setattr(app.state.store, "record_gemini_enforcement", fail)
        reply = client.post("/decisions", json=wire("훈련용 -----BEGIN PRIVATE KEY-----"))
        assert reply.json() == {"action": "HOLD", "reason_code": "qwen_audit_unavailable"}


def test_overload_and_timeout_hold_without_releasing_the_old_example(
    fixture, model, tmp_path, monkeypatch
):
    adapter = importlib.import_module("gemini_qwen_analysis")
    monkeypatch.setattr(adapter, "ANALYSIS_TIMEOUT", 1)
    model.release.clear()
    app = fixture.create_fixture_app(tmp_path / "time.db")
    waiting = wire("공개 자료를 요약해 줘")
    excess = wire("회의 코드 BLUE-1234")
    with (
        TestClient(app, base_url="http://127.0.0.1:18001") as client,
        ThreadPoolExecutor() as worker,
    ):
        first = worker.submit(client.post, "/decisions", json=waiting)
        assert model.started.wait(4)
        try:
            assert client.post("/decisions", json=excess).json() == {
                "action": "HOLD",
                "reason_code": "qwen_analysis_busy",
            }
            assert (
                app.state.store.detail(excess["request_id"])["qwen_analysis"]["error_code"]
                == "analysis_busy"
            )
            assert first.result(timeout=4).json() == {
                "action": "HOLD",
                "reason_code": "qwen_analysis_timeout",
            }
            audit = app.state.store.detail(waiting["request_id"])["qwen_analysis"]
            assert audit["error_code"] == "analysis_timeout"
            assert audit["processing_ms"] > 0
        finally:
            model.release.set()
        assert model.sources == [waiting["prompt"]]
        assert (
            client.post("/decisions", json=wire("훈련용 -----BEGIN PRIVATE KEY-----")).json()[
                "action"
            ]
            == "BLOCK"
        )


def test_combination_deadline_preserves_completed_original_evidence(
    fixture, model, tmp_path, monkeypatch
):
    adapter = importlib.import_module("gemini_qwen_analysis")
    monkeypatch.setattr(adapter, "ANALYSIS_TIMEOUT", 0.5)
    app = fixture.create_fixture_app(tmp_path / "slow-review.db")
    request = wire("우리는 매주 금요일에 자체휴강 합니다.")

    class WaitingReviewer:
        async def evaluate(self, *args):
            await asyncio.Event().wait()

    with TestClient(app, base_url="http://127.0.0.1:18001") as client:
        app.state.browser_analysis.combined = WaitingReviewer()
        assert client.post("/decisions", json=request).json() == {
            "action": "HOLD",
            "reason_code": "qwen_analysis_timeout",
        }
        audit = app.state.store.detail(request["request_id"])["qwen_analysis"]
        assert audit["classification"]["recommended_grade"] == "O"
        assert audit["status"] == "completed"
        assert audit["processing_ms"] >= 0


@pytest.mark.parametrize("mask", [True, False])
@pytest.mark.parametrize("provider", ["gemini.google.com", "chatgpt.com", "claude.ai"])
def test_verified_outcome_is_saved_and_cannot_reauthorize_a_later_retry(
    fixture, model, tmp_path, mask, provider
):
    original = wire("우리는 매주 금요일에 자체휴강 합니다.", provider)
    original_text = original["prompt"]
    marked = "금요일"
    masked_text = original_text.replace(marked, "[마스킹됨]")

    async def issue_evidence(request, version, analysis, classification):
        assert analysis.input.context.destination_id == provider
        raised = mask and version == 1
        if version == 1:
            assert request.prompt == analysis.input.text == original_text
            assert classification.recommended_grade == "O"
        else:
            assert version == 2 and analysis.input.text == masked_text
        authority = RequestContext(
            request_id=request.request_id,
            principal_id="test-user",
            session_id="session",
            permissions=frozenset({"external_llm.send"}),
        )
        result = AggregationResult(
            schema_version="0.1",
            request_id=request.request_id,
            analysis_id=str(analysis.metadata.analysis_id),
            principal_id=authority.principal_id,
            session_id=authority.session_id,
            direction="input",
            destination_id=provider,
            analysis_status="success",
            classification=Classification(
                original_grade="O", effective_grade="S" if raised else "O"
            ),
            combination_risk=CombinationRisk(detected=raised),
        )
        return authority, BoundAnalysis(
            body_version=version,
            prompt=analysis.input.text,
            result=result,
            mask_targets=(marked,) if raised else (),
        )

    database = tmp_path / "integration.db"
    app = fixture.create_fixture_app(database)
    with TestClient(app, base_url="http://127.0.0.1:18001") as client:
        app.state.browser_analysis.combined = importlib.import_module(
            "gemini_combination"
        ).CombinationReviewer(issue_evidence)
        response = client.post("/decisions", json=original)
        assert response.status_code == 200
        assert response.json()["action"] == ("MASK" if mask else "ALLOW")
        if mask:
            assert response.json()["masked_prompt"] == masked_text
        assert client.post("/decisions", json=original).json() == {
            "action": "HOLD",
            "reason_code": "qwen_fresh_request_required",
        }
        detail = app.state.store.detail(original["request_id"])
        assert detail["server_decision"]["action"] == response.json()["action"]
        assert model.sources == ([original_text, masked_text] if mask else [original_text])
    with sqlite3.connect(database) as saved:
        dump = "\n".join(saved.iterdump())
        assert original_text not in dump and masked_text not in dump
