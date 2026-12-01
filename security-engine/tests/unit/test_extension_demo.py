import json
from contextlib import contextmanager
from http.client import HTTPConnection
from threading import Thread

import pytest
from sqlalchemy.exc import SQLAlchemyError

from security_engine.api import extension_demo as demo
from security_engine.storage.admin import AdminStore


@pytest.fixture
def store(tmp_path):
    store = AdminStore(f"sqlite:///{(tmp_path / 'audit.db').as_posix()}", create_schema=True)
    yield store
    store.close()


@contextmanager
def serving(store, assets):
    with demo.open_gateway(store, assets, proxy_port=0, receiver_port=0) as proxy:
        thread = Thread(target=proxy.serve_forever)
        thread.start()
        try:
            yield proxy.server_port
        finally:
            proxy.shutdown()
            thread.join()


def send(
    port,
    method,
    target,
    prompt=None,
    host=demo.DEMO_HOST,
    origin=demo.DEMO_ORIGIN,
    *,
    include_headers=False,
):
    client = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        client.request(
            method,
            target,
            body=json.dumps({"prompt": prompt}) if prompt else None,
            headers={"Host": host, "Origin": origin, "Content-Type": "application/json"},
        )
        response = client.getresponse()
        result = response.status, json.loads(response.read())
        return (*result, response.headers) if include_headers else result
    finally:
        client.close()


def test_browser_proxy_decisions_bind_receipts_to_exact_variant(store, tmp_path, monkeypatch):
    received = []
    original = demo.ReceiverHandler.send_json

    def observe(self, status, obj):
        if status == 200:
            received.append(obj)
        return original(self, status, obj)

    monkeypatch.setattr(demo.ReceiverHandler, "send_json", observe)
    target = demo.DEMO_ORIGIN + "/chat"
    with serving(store, tmp_path) as port:
        for prompt, status, action, expected in [
            (demo.PUBLIC_TEXT, 200, "ALLOW", demo.PUBLIC_TEXT),
            ("공유 코드 DEMO-1234", 200, "MASK", demo.MASKED_TEXT),
            ("훈련용 -----BEGIN PRIVATE KEY-----", 403, "BLOCK", None),
            ("내용 미확인", 422, "HOLD", None),
            ("앞에 추가한 공유 코드 DEMO-1234", 422, "HOLD", None),
        ]:
            actual, result, headers = send(port, "POST", target, prompt, include_headers=True)
            assert (actual, result["action"], result.get("received_text")) == (
                status,
                action,
                expected,
            )
            detail = store.detail(result["request_id"])
            grade = {"ALLOW": "O", "BLOCK": "C"}.get(action)
            assert result["recommended_grade"] == grade
            assert headers["X-N2SF-Action"] == action
            assert headers["X-N2SF-Grade"] == (grade or "UNRESOLVED")
            assert headers["X-N2SF-Outcome"] == (
                "RECEIVED" if expected is not None else "NOT_FORWARDED"
            )
            assert all(a["classifications"] for a in detail["analyses"])
            assert len(detail["decisions"]) == 1
            event = detail["transmission_events"][-1]
            assert event["verified_delivery"] == (expected is not None)
            if expected is None:
                assert event["outcome"] == "NOT_FORWARDED"
            else:
                assert event["actual_recipient_scope_id"] == demo.SCOPE.recipient_scope_id
                assert event["payload_text_hash"] == demo.text_digest(expected)
                assert detail["exposure"]["confirmed"] == 1
            if action == "MASK":
                (masked,) = [a for a in detail["analyses"] if a["variant"] == "masked"]
                assert masked["analysis_id"] == event["payload_analysis_id"]
                assert masked["result"]["input"]["text"] == expected
    assert len(received) == 2


def test_gateway_rejects_other_authorities_and_origins_without_delivery(
    store, tmp_path, monkeypatch
):
    def unexpected(*args):
        pytest.fail("unapproved destination contacted the receiver")

    monkeypatch.setattr(demo, "deliver", unexpected)
    with serving(store, tmp_path) as port:
        assert send(port, "GET", demo.DEMO_ORIGIN + "/health")[1] == {
            "service": "n2sf-extension-demo",
            "status": "ok",
        }
        assert send(port, "CONNECT", "chatgpt.com:443", host="chatgpt.com:443")[0] == 403
        for target, host, origin in [
            ("http://other.test/chat", demo.DEMO_HOST, demo.DEMO_ORIGIN),
            (demo.DEMO_ORIGIN + "/chat", "other.test", demo.DEMO_ORIGIN),
            (demo.DEMO_ORIGIN + "/chat", demo.DEMO_HOST, "http://other.test"),
            ("/chat", demo.DEMO_HOST, demo.DEMO_ORIGIN),
            (demo.DEMO_ORIGIN + "/chat?next=http://other.test", demo.DEMO_HOST, demo.DEMO_ORIGIN),
        ]:
            assert send(port, "POST", target, demo.PUBLIC_TEXT, host, origin)[0] == 403
    assert store.overview()["total_requests"] == 0


def test_failed_audit_stops_send_and_failed_receipt_leaves_uncertainty(store, monkeypatch):
    gateway = demo.DemoGateway(store, 0, b"test")

    def fail_before_send(*args):
        raise SQLAlchemyError()

    with monkeypatch.context() as patch:
        patch.setattr(store, "ingest_decision", fail_before_send)
        patch.setattr(demo, "deliver", lambda *args: pytest.fail("send without durable decision"))
        status, response = gateway.handle_prompt(demo.PUBLIC_TEXT)
        assert (status, response["reason_code"]) == (503, "audit_unavailable")
    monkeypatch.setattr(demo, "deliver", lambda *args: False)
    status, response = gateway.handle_prompt(demo.PUBLIC_TEXT)
    assert (status, response["reason_code"]) == (503, "delivery_unknown")
    detail = store.detail(response["request_id"])
    assert (detail["exposure"]["uncertain"], detail["exposure"]["confirmed"]) == (1, 0)


def test_wrong_receipt_never_confirms_delivery(store, tmp_path, monkeypatch):
    original = demo.ReceiverHandler.send_json

    def wrong_receipt(self, status, obj):
        if status == 200:
            obj = {"proof": "0" * 64}
        return original(self, status, obj)

    monkeypatch.setattr(demo.ReceiverHandler, "send_json", wrong_receipt)
    with serving(store, tmp_path) as port:
        status, result, headers = send(
            port, "POST", demo.DEMO_ORIGIN + "/chat", demo.PUBLIC_TEXT, include_headers=True
        )
    assert status == 503 and result["reason_code"] == "delivery_unknown"
    assert "received_text" not in result and "X-N2SF-Outcome" not in headers
    detail = store.detail(result["request_id"])
    assert (detail["exposure"]["uncertain"], detail["exposure"]["confirmed"]) == (1, 0)


def test_failed_final_audit_retains_uncertainty_without_redispatch(store, tmp_path, monkeypatch):
    original = store.ingest_transmission
    writes = []

    def fail_final(event):
        writes.append(event.outcome)
        if event.verified_delivery:
            raise SQLAlchemyError()
        return original(event)

    monkeypatch.setattr(store, "ingest_transmission", fail_final)
    with serving(store, tmp_path) as port:
        status, result = send(port, "POST", demo.DEMO_ORIGIN + "/chat", demo.PUBLIC_TEXT)
    assert status == 503 and result["reason_code"] == "audit_finalize_failed"
    assert writes == ["UPSTREAM_UNCONFIRMED", "UPSTREAM_RESPONDED"]
    detail = store.detail(result["request_id"])
    assert (detail["exposure"]["uncertain"], detail["exposure"]["confirmed"]) == (1, 0)
