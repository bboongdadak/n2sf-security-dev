"""Create repeatable synthetic audit records without invoking an external LLM."""

import argparse
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import NAMESPACE_URL, UUID, uuid5

from security_engine.api.admin_models import AnalysisIngest, DecisionIngest, TransmissionIngest
from security_engine.api.admin_policy import load_classification_policy
from security_engine.engines.aggregation.risk.models import RiskAssessmentResult
from security_engine.storage.admin import AdminStore

DEMO_POLICY_PATH = Path(__file__).resolve().parents[1] / "policies/classification/admin-demo.json"


def record_id(name: str) -> UUID:
    return uuid5(NAMESPACE_URL, f"n2sf-admin-demo-v1/{name}")


def _model(model, payload: dict):
    return model.model_validate_json(json.dumps(payload, ensure_ascii=False, default=_json_value))


def _json_value(value):
    return value.isoformat() if isinstance(value, datetime) else str(value)


def analysis_payload(
    name: str,
    text: str,
    scope: dict,
    destination: str,
    when: datetime,
    *,
    variant: str = "original",
    status: str = "success",
) -> dict:
    """Use genuine AnalysisResult 1.0 fields with clearly synthetic source evidence."""
    input_id = record_id(f"{name}/{variant}/input")
    entity_id = record_id(f"{name}/{variant}/entity")
    mention_id = record_id(f"{name}/{variant}/mention")
    return {
        "scope": scope,
        "variant": variant,
        "result": {
            "schema_version": "1.0",
            "input": {
                "input_id": input_id,
                "context": {
                    "request_id": record_id(name),
                    "direction": "input",
                    "organization_id": scope["organization_id"],
                    "principal_id": scope["principal_id"],
                    "session_id": scope["session_id"],
                    "destination_id": destination,
                    "received_at": when,
                },
                "text": text,
            },
            "metadata": {
                "analysis_id": record_id(f"{name}/{variant}/analysis"),
                "analyzer": "synthetic-demo-fixture",
                "analyzer_version": "1.0",
            },
            "status": status,
            "issues": ["incomplete"] if status == "partial" else [],
            "mentions": [
                {
                    "mention_id": mention_id,
                    "entity_type": "project",
                    "source_span": {"input_id": input_id, "start": 0, "end": 2},
                }
            ],
            "entities": [
                {"entity_id": entity_id, "entity_type": "project", "mention_ids": [mention_id]}
            ],
            "statements": [
                {
                    "statement_id": record_id(f"{name}/{variant}/statement"),
                    "subject": {"kind": "entity", "entity_id": entity_id},
                    "predicate": "description",
                    "object": {"kind": "literal", "datatype": "string", "value": text[3:]},
                    "polarity": "positive",
                    "certainty": "certain",
                    "is_hypothetical": False,
                    "origin": "extracted",
                    "source_spans": [{"input_id": input_id, "start": 0, "end": len(text)}],
                }
            ],
        },
    }


def seed_risk_sample(store: AdminStore) -> None:
    """Replay one issued RiskEngine assessment and the synthetic history it used."""
    sample = json.loads(Path(__file__).with_name("admin_risk_sample.json").read_text("utf-8"))
    historical = _model(AnalysisIngest, sample["history"])
    current = _model(AnalysisIngest, sample["current"])
    result = _model(RiskAssessmentResult, sample["assessment"])
    decision_id = record_id("risk-history/decision")
    store.ingest_analysis(historical)
    store.ingest_decision(
        DecisionIngest(
            decision_id=decision_id,
            request_id=historical.result.input.context.request_id,
            analysis_id=historical.result.metadata.analysis_id,
            action="ALLOW",
            reason_code="synthetic_authorized_transfer",
            policy_version="synthetic-demo-v1",
            created_at=historical.result.input.context.received_at,
        )
    )
    store.ingest_transmission(
        TransmissionIngest(
            event_id=UUID(sample["history_event_id"]),
            attempt_id=UUID(sample["history_attempt_id"]),
            request_id=historical.result.input.context.request_id,
            decision_id=decision_id,
            payload_analysis_id=historical.result.metadata.analysis_id,
            payload_text_hash=hashlib.sha256(historical.result.input.text.encode()).hexdigest(),
            outcome="UPSTREAM_RESPONDED",
            observed_at=historical.result.input.context.received_at,
            actual_recipient_scope_id=historical.scope.recipient_scope_id,
            verified_delivery=True,
        )
    )
    store.ingest_analysis(current)
    store.ingest_risk_assessment(
        result, pending_observed_at=datetime.fromisoformat(sample["pending_observed_at"])
    )
    store.ingest_decision(
        DecisionIngest(
            decision_id=record_id("risk-review/decision"),
            request_id=current.result.input.context.request_id,
            analysis_id=current.result.metadata.analysis_id,
            action="HOLD",
            reason_code="review_required",
            policy_version="synthetic-demo-v1",
            created_at=result.evaluated_at + timedelta(seconds=1),
        )
    )


def seed_demo(store: AdminStore) -> int:
    """Idempotent fixtures; fixed IDs and timestamps deliberately survive restarts."""
    anchor = datetime(2026, 12, 1, 7, 0, tzinfo=UTC)
    cases = [
        (
            "public",
            "새빛 프로젝트의 공개 일정은 12월 20일입니다.",
            "ALLOW",
            "public_information",
            "UPSTREAM_RESPONDED",
        ),
        (
            "masked",
            "새빛 담당자 연락처는 010-0000-0000입니다.",
            "MASK",
            "personal_information_masked",
            "UPSTREAM_RESPONDED",
        ),
        (
            "blocked",
            "새빛 비공개 개발 예산은 4800만원입니다.",
            "BLOCK",
            "restricted_business_information",
            "NOT_FORWARDED",
        ),
        (
            "held",
            "새빛 비공개 계약 조건의 외부 공유 가능 여부가 불명확합니다.",
            "HOLD",
            "review_required",
            "NOT_FORWARDED",
        ),
        (
            "unknown",
            "새빛 공개 설명회는 온라인으로 진행됩니다.",
            "ALLOW",
            "public_information",
            "UPSTREAM_UNCONFIRMED",
        ),
        (
            "partial",
            "새빛 세부 일정은 아마 다음 달 확정될 수 있습니다.",
            "HOLD",
            "analysis_incomplete",
            "NOT_FORWARDED",
        ),
        ("waiting", "새빛 공개 소개 자료를 검토해 주세요.", None, None, None),
        (
            "unverified",
            "새빛 공개 자료의 제목은 함께 만드는 미래입니다.",
            "ALLOW",
            "public_information",
            "UPSTREAM_RESPONDED",
        ),
        (
            "internal-budget",
            "새빛 프로젝트의 내부 예산은 120만원입니다.",
            "HOLD",
            "budget_review",
            "NOT_FORWARDED",
        ),
        (
            "masked-header",
            "새빛 훈련용 표식은 -----BEGIN PRIVATE KEY-----입니다.",
            "MASK",
            "synthetic_header_masked",
            "UPSTREAM_RESPONDED",
        ),
    ]
    for index, (name, text, action, reason, outcome) in enumerate(cases):
        when = anchor + timedelta(minutes=index * 8)
        scope = {
            "organization_id": "demo-organization",
            "principal_id": "demo-user-01" if index % 2 == 0 else "demo-user-02",
            "session_id": "demo-session-a" if index % 2 == 0 else "demo-session-b",
            "recipient_scope_id": "demo-recipient-a" if index % 2 == 0 else "demo-recipient-b",
        }
        destination = "mock-chatgpt" if index % 2 == 0 else "mock-claude"
        original = analysis_payload(
            name,
            text,
            scope,
            destination,
            when,
            status="partial" if name == "partial" else "success",
        )
        if name == "internal-budget":
            budget = original["result"]["statements"][0]
            budget["predicate"] = "budget"
            budget["object"]["value"] = "120만원"
        store.ingest_analysis(_model(AnalysisIngest, original))
        final_analysis = original
        if action == "MASK":
            final_analysis = analysis_payload(
                name,
                "새빛 훈련용 표식은 [마스킹됨]입니다."
                if name == "masked-header"
                else "새빛 담당자 연락처는 [마스킹됨]입니다.",
                scope,
                destination,
                when,
                variant="masked",
            )
            store.ingest_analysis(_model(AnalysisIngest, final_analysis))
        if action is None:
            continue
        analysis_id = final_analysis["result"]["metadata"]["analysis_id"]
        decision_id = record_id(f"{name}/decision")
        store.ingest_decision(
            _model(
                DecisionIngest,
                {
                    "decision_id": decision_id,
                    "request_id": record_id(name),
                    "analysis_id": analysis_id,
                    "action": action,
                    "reason_code": reason,
                    "policy_version": "synthetic-demo-v1",
                    "created_at": when + timedelta(seconds=2),
                },
            )
        )
        sent = outcome != "NOT_FORWARDED"
        final_text = final_analysis["result"]["input"]["text"]
        verified = name in {"public", "masked", "masked-header"}
        store.ingest_transmission(
            _model(
                TransmissionIngest,
                {
                    "event_id": record_id(f"{name}/event"),
                    "attempt_id": record_id(f"{name}/attempt"),
                    "request_id": record_id(name),
                    "decision_id": decision_id,
                    "payload_analysis_id": analysis_id if sent else None,
                    "payload_text_hash": hashlib.sha256(final_text.encode("utf-8")).hexdigest()
                    if sent
                    else None,
                    "outcome": outcome,
                    "observed_at": when + timedelta(seconds=3),
                    "upstream_status": 200 if outcome == "UPSTREAM_RESPONDED" else None,
                    "actual_recipient_scope_id": scope["recipient_scope_id"] if verified else None,
                    "verified_delivery": verified,
                },
            )
        )
    seed_risk_sample(store)
    return len(cases) + 2  # One prior delivery and the evaluated request.


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database-url", default="sqlite:///admin-demo.sqlite3")
    args = parser.parse_args()
    store = AdminStore(
        args.database_url, classification_policy=load_classification_policy(DEMO_POLICY_PATH)
    )
    store.create_schema()
    print(f"Synthetic demo requests ready: {seed_demo(store)}")
    store.close()


if __name__ == "__main__":
    main()
