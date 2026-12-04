"""Verify an explicit S-to-masked-O policy with the real local HTTP proxy and receiver."""

import argparse
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import httpx
from sqlalchemy import select
from synthetic_delivery import FIXTURES, call_proxy

from security_engine.api.admin_policy import load_classification_policy
from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import OllamaClient, OllamaSettings
from security_engine.core.models import InputData
from security_engine.synthetic_delivery.config import load_policy
from security_engine.synthetic_delivery.ledger import receipts
from security_engine.synthetic_delivery.protocol import CALLER_HEADER, DESTINATION, Chat
from security_engine.synthetic_delivery.runtime import local_analysis, run_services
from transformation.masking import MASK_TOKEN

OWNER = "솔잎장치"
SENSITIVE_VALUE = "192.0.2.73"


def fixture_analysis(target: str):
    def reply(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.40.19"})
        incoming = json.loads(request.content)
        source = json.loads(incoming["messages"][-1]["content"])["source"]
        content = {"entities": [], "attributes": [], "relations": []}
        if target in source:
            content["entities"] = [{"name": OWNER, "type": "device"}]
            content["attributes"] = [
                {
                    "subject": OWNER,
                    "predicate": "ip_address",
                    "value": SENSITIVE_VALUE,
                    "evidence": target,
                    "polarity": "positive",
                    "certainty": "certain",
                    "is_hypothetical": False,
                }
            ]
        return httpx.Response(
            200,
            json={
                "model": incoming["model"],
                "done": True,
                "done_reason": "stop",
                "message": {"role": "assistant", "content": json.dumps(content)},
            },
        )

    async def analyze(data: InputData):
        async with OllamaClient(OllamaSettings(), transport=httpx.MockTransport(reply)) as client:
            return await InformationAnalyzer(client).analyze(data)

    return analyze


def verify(directory: Path, mitmdump: Path, *, live: bool) -> None:
    policy = load_policy(FIXTURES / "mask-policy.json")
    classification = load_classification_policy(FIXTURES / "mask-classification.json")
    (approval,) = policy.original_masks
    replacement = next(
        rule.text
        for rule in classification.public_approvals
        if rule.rule_id == approval.replacement_source
    )
    original = replacement.replace(MASK_TOKEN, approval.target)
    conversation = next(
        row.conversation_id for row in policy.registrations if row.name == approval.registration
    )
    analysis = (
        local_analysis(OllamaSettings.from_env()) if live else fixture_analysis(approval.target)
    )
    entered, resume = Event(), Event()

    async def controlled(data: InputData):
        if data.text == original:
            entered.set()
            if not resume.wait(timeout=8):
                raise RuntimeError("release_gate_test_timed_out")
        return await analysis(data)

    with (
        run_services(
            directory=directory,
            mitmdump=mitmdump,
            policy=policy,
            classification=classification,
            analyze=analysis if live else controlled,
            proxy_port=0,
            decision_port=0,
            admin_port=0,
        ) as services,
        httpx.Client(trust_env=False, timeout=8) as audit,
    ):
        scope = services.delivery.scopes[approval.registration].key
        assert services.delivery.store.exposure_state(scope)["confirmed"] == []
        incoming = Chat(prompt=original, conversation_id=conversation)
        concurrency_hold = None
        if live:
            response = call_proxy(directory, approval.registration, incoming)
        else:
            with ThreadPoolExecutor(max_workers=1) as executor:
                first = executor.submit(call_proxy, directory, approval.registration, incoming)
                try:
                    assert entered.wait(timeout=5)
                    later = call_proxy(
                        directory,
                        approval.registration,
                        Chat(prompt=replacement, conversation_id=conversation),
                    )
                    assert later.status_code == 403
                    concurrency_hold = later.json().get("reason_code")
                    assert concurrency_hold == "delivery_scope_unresolved"
                finally:
                    resume.set()
                response = first.result(timeout=10)
        assert response.status_code == 200, (
            response.status_code,
            response.json().get("reason_code"),
        )
        receipt = response.json()
        store = services.delivery.store
        with store.engine.connect() as connection:
            (row,) = connection.execute(select(receipts)).mappings()
        expected_bytes = Chat(prompt=replacement, conversation_id=conversation).wire()
        assert row["body"] == expected_bytes
        assert SENSITIVE_VALUE.encode() not in row["body"]
        forwarded = Chat.model_validate_json(row["body"])
        assert forwarded.prompt == "공지. [마스킹됨] 일반 안내."

        admin = f"http://127.0.0.1:{services.admin_port}"
        page = audit.get(f"{admin}/")
        assert page.status_code == 200 and "assets/index-" in page.text
        for route in ("api/requests", "api/console/requests"):
            view = audit.get(f"{admin}/{route}/{receipt['request_id']}")
            view.raise_for_status()
            assert SENSITIVE_VALUE not in view.text
            detail = view.json()
            (record,) = detail["decisions"]
            assert (record["action"], record["reason_code"], record["original_grade"]) == (
                "MASK",
                "replacement_approved",
                "S",
            )
            assert [item["variant"] for item in detail["analyses"]] == ["masked"]
            (event,) = detail["transmission_events"]
            assert event["verified_delivery"] is True and event["event_id"] == receipt["receipt_id"]
            assert event["actual_recipient_scope_id"] == scope.recipient_scope_id
            assert event["payload_analysis_id"] == record["analysis_id"]

        caller = (directory / f"{approval.registration}.caller-key").read_text(encoding="ascii")
        with httpx.Client(
            proxy=f"http://127.0.0.1:{services.proxy_port}", trust_env=False, timeout=8
        ) as proxy:
            invalid = proxy.post(
                DESTINATION,
                headers={CALLER_HEADER: caller},
                json={
                    "prompt": original,
                    "conversation_id": conversation,
                    "private_extra": "synthetic",
                },
            )
        assert invalid.status_code in (400, 403), invalid.status_code
        projection = store.exposure_state(scope)
        assert len(projection["confirmed"]) == 1 and not projection["uncertain"]
        print(
            json.dumps(
                {
                    "model_transport": "local_ollama" if live else "deterministic_fixture",
                    "prior_deliveries": 0,
                    "same_recipient_concurrency_hold": concurrency_hold,
                    "from_grade": "S",
                    "action": "MASK",
                    "reason_code": "replacement_approved",
                    "receiver_acceptances": 1,
                    "sensitive_value_absent": True,
                    "surrounding_text_preserved": True,
                    "audit_views_redacted": 2,
                    "unaudited_extra_field_status": invalid.status_code,
                    "request_id": receipt["request_id"],
                },
                ensure_ascii=False,
            )
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--mitmdump", type=Path, default=os.getenv("N2SF_VERIFY_MITMDUMP"))
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()
    if args.mitmdump is None:
        parser.error("--mitmdump or N2SF_VERIFY_MITMDUMP required")
    verify(args.run_dir, args.mitmdump, live=args.live)
