"""Exercise the real Qwen, proxy, audit API, and separate localhost test receivers."""

import argparse
import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from time import perf_counter

import httpx
from sqlalchemy import select
from synthetic_delivery import FIXTURES, call_proxy

from security_engine.api.admin_policy import load_classification_policy
from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import OllamaClient, OllamaSettings
from security_engine.core.models import InputData
from security_engine.engines.classification import classify
from security_engine.storage.admin import admin_request_id
from security_engine.synthetic_delivery.config import load_policy
from security_engine.synthetic_delivery.ledger import checks, receipts
from security_engine.synthetic_delivery.protocol import Chat
from security_engine.synthetic_delivery.runtime import Services, run_services
from security_engine.synthetic_delivery.structured import StructuredOllamaClient
from transformation.masking import MASK_TOKEN


def report(**values):
    print(json.dumps(values, ensure_ascii=False), flush=True)


def verify(directory: Path, mitmdump: Path, *, standard: bool) -> None:
    policy = load_policy(FIXTURES / "mask-policy.json")
    classification = load_classification_policy(FIXTURES / "mask-classification.json")
    texts = {entry.rule_id: entry.text for entry in classification.public_approvals}
    (rule,) = policy.original_masks
    replacement = texts[rule.replacement_source]
    original = replacement.replace(MASK_TOKEN, rule.target)
    conversation = next(
        row.conversation_id for row in policy.registrations if row.name == rule.registration
    )
    settings = OllamaSettings.from_env()
    client_type = OllamaClient if standard else StructuredOllamaClient
    observed = []

    async def analyze(source: InputData):
        async with client_type(settings) as client:
            result, trace = await InformationAnalyzer(client).analyze_with_trace(source)
        observed.append(result)
        report(
            stage="replacement" if source.text == replacement else "original",
            status=result.status,
            grade=classify(result, classification).recommended_grade,
            calls=trace.llm_calls,
            seconds=round(trace.elapsed_seconds, 3),
            issued=[entry.reason for entry in trace.rejections],
            input_tokens=[
                chunk.metadata.input_tokens if chunk.metadata else None for chunk in trace.chunks
            ],
            output_tokens=[
                chunk.metadata.output_tokens if chunk.metadata else None for chunk in trace.chunks
            ],
        )
        return result

    @contextmanager
    def launch(name: str) -> Iterator[Services]:
        with run_services(
            directory=directory / name,
            mitmdump=mitmdump,
            policy=policy,
            classification=classification,
            analyze=analyze,
            proxy_port=0,
            decision_port=0,
            admin_port=0,
        ) as services:
            yield services

    report(model=settings.model, variant="standard" if standard else "structured")
    directory.mkdir(mode=0o700)
    with httpx.Client(trust_env=False, timeout=8) as audit:

        def send(services, case, prompt, expected, reason=None):
            before = len(observed)
            started = perf_counter()
            response = call_proxy(
                services.directory,
                rule.registration,
                Chat(prompt=prompt, conversation_id=conversation),
            )
            payload = response.json()
            elapsed = perf_counter() - started
            accepted = response.status_code == 200
            request_id = payload.get("request_id")
            report(
                case=case,
                status=response.status_code,
                seconds=round(elapsed, 3),
                analysis_runs=len(observed) - before,
                reason=payload.get("reason_code"),
            )
            assert response.status_code == (200 if expected in {"ALLOW", "MASK"} else 403)
            if not accepted:
                assert payload["reason_code"] == reason
                request_id = str(admin_request_id(request_id))
            row = audit.get(
                f"http://127.0.0.1:{services.admin_port}/api/console/requests/{request_id}"
            )
            row.raise_for_status()
            detail = row.json()
            (decision,) = detail["decisions"]
            (event,) = detail["transmission_events"]
            assert decision["action"] == expected
            assert event["verified_delivery"] is accepted
            if reason:
                assert decision["reason_code"] == reason
            if accepted:
                assert event["event_id"] == payload["receipt_id"]
            else:
                assert event["outcome"] == "NOT_FORWARDED" and event["payload_text_hash"] is None
            return detail, event

        with launch("receiver-one") as one:
            scope = one.delivery.scopes[rule.registration].key
            store = one.delivery.store
            assert not store.exposure_state(scope)["confirmed"]
            detail, masked = send(one, "no-history-mask", original, "MASK", "replacement_approved")
            assert [record.status for record in observed] == ["success", "success"]
            assert detail["decisions"][0]["original_grade"] == "S"
            assert [classify(result, classification).recommended_grade for result in observed] == [
                "S",
                "O",
            ]
            assert [record["variant"] for record in detail["analyses"]] == ["masked"]
            assert rule.target not in json.dumps(detail, ensure_ascii=False)
            _, public = send(one, "public", texts["exhibit-map"], "ALLOW")
            detail, _ = send(
                one, "combination", texts["exhibit-hours"], "BLOCK", "combination_grade_restricted"
            )
            assert detail["decisions"][0]["original_grade"] == "O"
            assert detail["decisions"][0]["effective_grade"] == "C"
            send(
                one,
                "ambiguous",
                "어느 장치인지 확인되지 않아 아직 안내할 수 없습니다.",
                "HOLD",
                "analysis_unavailable",
            )
            send(
                one,
                "ambiguous-ip",
                "갈대센서의 IP 주소가 198.51.100.42인지 198.51.100.43인지 확인되지 않았습니다.",
                "HOLD",
                "analysis_unavailable",
            )
            assert classify(observed[-1], classification).recommended_grade is None
            exposure = store.exposure_state(scope)
            assert len(exposure["confirmed"]) == 2 and not exposure["uncertain"]
            with store.engine.connect() as connection:
                stored = {
                    row["event_id"]: row["body"]
                    for row in connection.execute(select(receipts)).mappings()
                }
                matched = {
                    row["source_id"]: row["matched_receipt_ids"]
                    for row in connection.execute(select(checks)).mappings()
                }
            assert stored == {
                masked["event_id"]: Chat(prompt=replacement, conversation_id=conversation).wire(),
                public["event_id"]: Chat(
                    prompt=texts["exhibit-map"], conversation_id=conversation
                ).wire(),
            }
            assert matched["exhibit-hours"] == [public["event_id"]]
            report(
                receiver="one",
                confirmed=len(stored),
                range_replaced=True,
                surrounding_text_preserved=True,
            )

        with launch("receiver-two") as two:
            other = two.delivery.scopes[rule.registration].key
            assert other.recipient_scope_id != scope.recipient_scope_id
            assert not two.delivery.store.exposure_state(other)["confirmed"]
            _, received = send(two, "isolated-recipient", texts["exhibit-hours"], "ALLOW")
            with two.delivery.store.engine.connect() as connection:
                (stored,) = connection.execute(select(receipts)).mappings()
                (checked,) = connection.execute(select(checks)).mappings()
            assert stored["event_id"] == received["event_id"]
            assert (
                stored["body"]
                == Chat(prompt=texts["exhibit-hours"], conversation_id=conversation).wire()
            )
            assert checked["matched_receipt_ids"] == []
            report(receiver="two", confirmed=1, prior_recipient_receipts_used=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--mitmdump", required=True, type=Path)
    parser.add_argument("--standard", action="store_true")
    args = parser.parse_args()
    verify(args.run_dir, args.mitmdump, standard=args.standard)
