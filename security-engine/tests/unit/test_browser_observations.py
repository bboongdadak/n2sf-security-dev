from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from security_engine.api.admin import create_app


@pytest.fixture
def client(tmp_path):
    app = create_app(f"sqlite:///{(tmp_path / 'browser.db').as_posix()}", "test-" * 8)
    app.state.store.create_schema()
    with TestClient(app, base_url="http://127.0.0.1:8765") as http:
        yield http
    app.state.store.close()


def test_scoped_grant_and_replay(client):
    link = "/api/browser-link"
    path = "/api/browser-observations"
    origin = "http://127.0.0.1:8765"
    extension = "a" * 32
    pair = {"Origin": origin, "Sec-Fetch-Site": "same-origin", "X-N2SF-Extension": extension}
    for invalid in [{"Origin": "https://other.test"}, {"Sec-Fetch-Site": "cross-site"}]:
        assert client.post(link, headers={**pair, **invalid}).status_code == 403
    token = client.post(link, headers=pair).json()["token"]
    headers = {"Origin": f"chrome-extension://{extension}", "X-N2SF-Observer": token}
    record = {
        "request_id": str(uuid4()),
        "provider": "gemini.google.com",
        "observed_at": "2026-12-01T10:00:00Z",
        "reason": "public_unconfirmed",
    }
    assert client.post(path, json=record).status_code == 401
    assert (
        client.post(
            path, headers={**headers, "Origin": "chrome-extension://" + "b" * 32}, json=record
        ).status_code
        == 401
    )
    assert (
        client.post(path, headers=headers, json={**record, "text": "synthetic"}).status_code == 422
    )
    assert (
        client.post(path, headers=headers, json={**record, "reason": "arbitrary"}).status_code
        == 422
    )
    for invalid in ("not-a-uuid", record["request_id"]):
        assert (
            client.post(
                path, headers=headers, json={**record, "decision_request_id": invalid}
            ).status_code
            == 422
        )
    assert client.post(path, headers=headers, json=record).status_code == 201
    assert client.post(path, headers=headers, json=record).status_code == 200
    assert (
        client.post(path, headers=headers, json={**record, "reason": "shared_code"}).status_code
        == 409
    )
    assert (
        client.post("/internal/analyses", headers={"X-Ingest-Token": token}, json={}).status_code
        == 401
    )
    rows = client.get("/api/requests?q=gemini&action=HOLD&outcome=BROWSER_ONLY").json()
    assert rows["total"] == 1
    assert rows["items"][0]["source"] == "chrome_extension"
    detail = client.get("/api/requests/" + record["request_id"]).json()
    assert detail["browser_decision"] == {"action": "HOLD", "reason": "public_unconfirmed"}
    assert detail["analyses"] == detail["transmission_events"] == []
    overview = client.get("/api/overview").json()
    assert overview["analysis_gaps"] == 0
    assert overview["transmissions"]["BROWSER_ONLY"] == overview["total_requests"] == 1
