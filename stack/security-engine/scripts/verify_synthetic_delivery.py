"""Explicit deterministic model transport for localhost delivery regression only."""

import argparse
import json
import os
from pathlib import Path
from uuid import uuid4

import httpx
from sqlalchemy import select
from synthetic_delivery import FIXTURES, call_proxy

from schemas.decisions import DecisionRequest
from security_engine.api.admin_policy import load_classification_policy
from security_engine.api.difc_audit import admin_decision_id
from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import OllamaClient, OllamaSettings
from security_engine.core.models import InputData
from security_engine.storage.admin import admin_request_id, text_digest
from security_engine.synthetic_delivery.config import load_policy
from security_engine.synthetic_delivery.ledger import checks, receipts
from security_engine.synthetic_delivery.protocol import (
    CALLER_HEADER,
    DESTINATION,
    HOST,
    REQUEST_HEADER,
    SERVICE_HEADER,
    TICKET_HEADER,
    Chat,
    wire_digest,
)
from security_engine.synthetic_delivery.runtime import run_services


def fixture_analysis(partial_text: str):
    def model(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.40.19"})
        assert request.method == "POST" and request.url.path == "/api/chat"
        incoming = json.loads(request.content)
        source = json.loads(incoming["messages"][-1]["content"])["source"]
        # A deliberately malformed candidate exercises the real decoder and validation.
        entities = [{"name": 0}] if source == partial_text else []
        content = json.dumps({"entities": entities, "attributes": [], "relations": []})
        return httpx.Response(
            200,
            json={
                "model": incoming["model"],
                "done": True,
                "done_reason": "stop",
                "message": {"role": "assistant", "content": content},
            },
        )

    async def analyze(source: InputData):
        async with OllamaClient(OllamaSettings(), transport=httpx.MockTransport(model)) as client:
            return await InformationAnalyzer(client).analyze(source)

    return analyze


def verify(directory: Path, mitmdump: Path) -> None:
    policy = load_policy(FIXTURES / "closed-policy.json")
    classified = load_classification_policy(FIXTURES / "classification.json")
    prompts = {approval.rule_id: approval.text for approval in classified.public_approvals}
    partial = prompts["documentation-address"]
    conversation = policy.registrations[0].conversation_id
    first = Chat(prompt=prompts["exhibit-map"], conversation_id=conversation)
    followup = Chat(prompt=prompts["exhibit-hours"], conversation_id=conversation)

    with (
        run_services(
            directory=directory,
            mitmdump=mitmdump,
            policy=policy,
            classification=classified,
            analyze=fixture_analysis(partial),
            proxy_port=0,
            decision_port=0,
            admin_port=0,
        ) as services,
        httpx.Client(trust_env=False, timeout=10) as local,
        httpx.Client(
            proxy=f"http://{HOST}:{services.proxy_port}",
            trust_env=False,
            timeout=10,
        ) as proxy,
    ):
        admin = f"http://{HOST}:{services.admin_port}/api"
        decision_url = f"http://{HOST}:{services.decision_port}/decisions"
        caller = (directory / "publisher.caller-key").read_text(encoding="ascii")
        headers = {CALLER_HEADER: caller, "Content-Type": "application/json"}
        assert proxy.post(DESTINATION, content=first.wire()).status_code == 403
        assert local.post(DESTINATION, content=first.wire(), headers=headers).status_code == 403
        wire_request = DecisionRequest(
            request_id=uuid4().hex,
            destination=DESTINATION,
            conversation_id=conversation,
            prompt=first.prompt,
        )
        assert local.post(decision_url, json=wire_request.model_dump()).status_code == 401
        assert (
            proxy.post(
                f"{DESTINATION}?synthetic=1",
                content=first.wire(),
                headers=headers,
            ).status_code
            == 403
        )
        assert local.get(f"{admin}/requests").json()["items"] == []
        print("unauthenticated proxy/decision/receiver and wrong path rejected", flush=True)

        sent = proxy.post(
            DESTINATION,
            content=first.wire(),
            headers={
                **headers,
                TICKET_HEADER: "caller-placeholder",
                REQUEST_HEADER: "caller-request",
                SERVICE_HEADER: "caller-service",
                "X-Principal-Id": "caller-principal",
            },
        )
        assert sent.status_code == 200, (sent.status_code, sent.text)
        accepted = sent.json()
        accepted_id = accepted["request_id"]
        assert accepted["decision_id"] == str(admin_decision_id(accepted_id))
        assert accepted["wire_hash"] == wire_digest(first.wire())
        detail = local.get(f"{admin}/requests/{accepted_id}").json()
        (analysis,) = detail["analyses"]
        (event,) = detail["transmission_events"]
        expected_scope = services.delivery.scopes["publisher"].key
        assert detail["request"] == {
            "request_id": accepted_id,
            "destination_id": "external-llm",
            **expected_scope.model_dump(),
            "created_at": detail["request"]["created_at"],
        }
        assert analysis["result"]["input"]["text"].encode("utf-8") == first.prompt.encode("utf-8")
        assert analysis["text_hash"] == text_digest(first.prompt)
        assert event == {
            "event_id": accepted["receipt_id"],
            "attempt_id": accepted["attempt_id"],
            "request_id": accepted_id,
            "decision_id": accepted["decision_id"],
            "payload_analysis_id": analysis["analysis_id"],
            "payload_text_hash": text_digest(first.prompt),
            "actual_recipient_scope_id": expected_scope.recipient_scope_id,
            "outcome": "UPSTREAM_RESPONDED",
            "verified_delivery": True,
            "upstream_status": 200,
            "observed_at": event["observed_at"],
        }
        print(f"accepted via real team proxy: {json.dumps(accepted)}", flush=True)

        def denied(name, chat, action, reason, analysis_status=None):
            response = call_proxy(directory, name, chat)
            assert response.status_code == 403, (response.status_code, response.text)
            payload = response.json()
            assert payload["reason_code"] == reason
            request_id = str(admin_request_id(payload["request_id"]))
            row = local.get(f"{admin}/requests/{request_id}").json()
            (decision,) = row["decisions"]
            assert decision["action"] == action
            assert decision["reason_code"] == reason
            assert decision["decision_id"] == str(admin_decision_id(payload["request_id"]))
            (blocked,) = row["transmission_events"]
            assert blocked["outcome"] == "NOT_FORWARDED" and not blocked["verified_delivery"]
            assert blocked["payload_text_hash"] is None
            if analysis_status is not None:
                (result,) = row["analyses"]
                assert result["result"]["status"] == analysis_status
            else:
                assert row["analyses"] == []
            print(f"{action} {reason} {request_id} NOT_FORWARDED", flush=True)
            return row

        combined = denied("publisher", followup, "BLOCK", "combination_grade_restricted", "success")
        assert combined["decisions"][0]["original_grade"] == "O"
        assert combined["decisions"][0]["effective_grade"] == "C"
        denied("observer", first, "BLOCK", "permission_denied")
        denied(
            "publisher",
            Chat(prompt=first.prompt, conversation_id="wrong-session"),
            "HOLD",
            "context_unverified",
        )
        denied(
            "publisher",
            Chat(prompt=partial, conversation_id=conversation),
            "HOLD",
            "analysis_unavailable",
            "partial",
        )
        denied(
            "publisher",
            Chat(prompt="Unregistered synthetic text.", conversation_id=conversation),
            "HOLD",
            "analysis_unavailable",
        )
        protected_marker = "-----BEGIN " + "PRIVATE KEY-----"
        restricted = denied(
            "publisher",
            Chat(prompt=protected_marker, conversation_id=conversation),
            "BLOCK",
            "original_grade_restricted",
        )
        assert restricted["decisions"][0]["original_grade"] == "C"
        assert protected_marker not in json.dumps(restricted)

        store = services.delivery.store
        exposure = store.exposure_state(expected_scope)
        assert exposure["coverage"] == "partial" and exposure["issues"] == ["history_unverified"]
        assert len(exposure["confirmed"]) == 1 and not exposure["uncertain"]
        with store.engine.connect() as connection:
            (received,) = connection.execute(select(receipts)).mappings()
            by_source = {
                row["source_id"]: row for row in connection.execute(select(checks)).mappings()
            }
        assert received["body"] == first.wire()
        assert received["wire_hash"] == wire_digest(first.wire())
        assert received["event_id"] == event["event_id"]
        assert by_source["exhibit-map"]["matched_receipt_ids"] == []
        assert by_source["exhibit-hours"]["matched_receipt_ids"] == [event["event_id"]]
        listed = local.get(f"{admin}/requests", params={"outcome": "NOT_FORWARDED"}).json()
        assert len(listed["items"]) == 6
        print("AdminStore and the receiver journal agree: 1 verified, 0 uncertain, 6 not forwarded")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--mitmdump", type=Path, default=os.getenv("N2SF_VERIFY_MITMDUMP"))
    args = parser.parse_args()
    if args.mitmdump is None:
        parser.error("--mitmdump or N2SF_VERIFY_MITMDUMP is required")
    print("model transport: deterministic fixture; live Ollama was not called", flush=True)
    verify(args.run_dir, args.mitmdump)


if __name__ == "__main__":
    main()
