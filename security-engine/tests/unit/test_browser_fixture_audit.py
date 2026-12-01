import importlib
import sqlite3
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from schemas.decisions import DecisionRequest
from security_engine.api.admin import create_app


@pytest.mark.parametrize(
    ("prompt", "masked"),
    [
        ("회의 코드 BLUE-1234", "회의 코드 [마스킹됨]"),
        ("회의코드 BLUE-1234", "회의코드 [마스킹됨]"),
        ("회의 코드 BLUE-1234 확인", "회의 코드 [마스킹됨] 확인"),
        ("회의코드 BLUE-1234 확인", "회의코드 [마스킹됨] 확인"),
        ("회의코드 BLUE-1235", None),
        ("회의코드 BLUE-1234 확인 후 공유", None),
    ],
)
def test_meeting_code_only_masks_supported_examples(prompt, masked, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    fixture = importlib.import_module("serve_browser_decision_fixture")
    request = DecisionRequest(
        request_id=str(uuid4()), destination="https://gemini.google.com", prompt=prompt
    )
    decision = fixture.fixture_decision(request)
    assert decision.masked_prompt == masked
    if masked is None:
        assert (decision.action, decision.reason_code) == ("HOLD", "fixture_unrecognized")
    else:
        assert (decision.action, decision.reason_code) == ("MASK", "fixture_masked")


def test_fixture_decision_and_extension_outcome_share_one_dashboard_request(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    fixture = importlib.import_module("serve_browser_decision_fixture")
    database = tmp_path / "shared.db"
    admin = create_app(f"sqlite:///{database.as_posix()}", uuid4().hex)
    rid, oid = str(uuid4()), str(uuid4())
    extension = "b" * 32
    wire = {
        "destination": "https://gemini.google.com",
        "request_id": rid,
        "prompt": "회의 코드 BLUE-1234",
    }
    try:
        with (
            TestClient(
                fixture.create_fixture_app(database, gemini_qwen=False),
                base_url="http://127.0.0.1:18001",
            ) as policy,
            TestClient(admin, base_url="http://127.0.0.1:8765") as dashboard,
        ):
            assert (
                policy.post(
                    "/decisions", headers={"Origin": wire["destination"]}, json=wire
                ).status_code
                == 403
            )
            assert dashboard.get("/api/requests").json()["total"] == 0
            origin = {"Origin": f"chrome-extension://{extension}"}
            response = policy.post("/decisions", headers=origin, json=wire)
            assert response.status_code == 200
            assert response.json() == {
                "action": "MASK",
                "reason_code": "fixture_masked",
                "masked_prompt": "회의 코드 [마스킹됨]",
            }
            path = f"/api/requests/{rid}"
            assert dashboard.get(path).json()["browser_observations"] == []
            assert policy.post("/decisions", headers=origin, json=wire).status_code == 200
            edited = {**wire, "prompt": wire["prompt"] + " 확인"}
            assert policy.post("/decisions", headers=origin, json=edited).status_code == 409
            grant = dashboard.post(
                "/api/browser-link",
                headers={
                    "Origin": "http://127.0.0.1:8765",
                    "Sec-Fetch-Site": "same-origin",
                    "X-N2SF-Extension": extension,
                },
            )
            headers = {**origin, "X-N2SF-Observer": grant.json()["token"]}
            observation = {
                "request_id": oid,
                "decision_request_id": rid,
                "provider": "gemini.google.com",
                "observed_at": "2026-12-02T09:00:00Z",
                "reason": "draft_changed",
            }
            for status in (201, 200):
                assert (
                    dashboard.post(
                        "/api/browser-observations", headers=headers, json=observation
                    ).status_code
                    == status
                )
            (row,) = dashboard.get("/api/requests").json()["items"]
            assert (row["request_id"], row["action"], row["browser_action"]) == (
                rid,
                "MASK",
                "HOLD",
            )
            detail = dashboard.get(path).json()
            assert detail["server_decision"]["reason_code"] == "fixture_masked"
            assert detail["server_decision"]["source"] == "fixture"
            assert detail["browser_observations"][0]["observation_id"] == oid
            assert detail["browser_observations"][0]["reason"] == "draft_changed"
            assert detail["transmission_events"] == []
            assert dashboard.get("/api/overview").json()["total_requests"] == 1
    finally:
        admin.state.store.close()
    with sqlite3.connect(database) as saved:
        dump = "\n".join(saved.iterdump())
    assert wire["prompt"] not in dump
    assert response.json()["masked_prompt"] not in dump
