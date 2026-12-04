"""Publish approved synthetic text, including individually public combination blocks."""

import json

from policy.decisions import POLICY_ID
from security_engine.api.admin_models import TransmissionIngest
from security_engine.api.difc_audit import admin_decision_id
from security_engine.core.models import AnalysisResult, ScopeKey
from security_engine.engines.classification import classify
from security_engine.storage.admin import AuditNotFound, text_digest

from .config import DESTINATION_ID
from .protocol import Chat, wire_digest
from .review import ACTIONS, REASONS, grade
from .service import SyntheticDelivery, _public_source


def _fields(record: dict, *keys: str) -> dict:
    return {key: record.get(key) for key in keys}


def render_team_demo(detail: dict, delivery: SyntheticDelivery) -> dict:
    request = detail["request"]
    state = next(
        (
            row
            for row in delivery.scopes.values()
            if all(request[key] == value for key, value in row.scope.model_dump().items())
            and request["destination_id"] == DESTINATION_ID
        ),
        None,
    )

    decisions = detail["decisions"]
    decision = decisions[0] if len(decisions) == 1 else {}
    action = decision.get("action")
    action = action if action in ACTIONS else "PENDING"
    reason = decision.get("reason_code")
    reason = reason if reason in REASONS else None
    event_list = detail["transmission_events"]
    event = event_list[0] if len(event_list) == 1 else {}

    bound_event = bool(
        decision
        and event.get("decision_id")
        == decision["decision_id"]
        == str(admin_decision_id(request["request_id"]))
        and event.get("request_id") == request["request_id"]
    )
    state_label = "unconfirmed"
    if (
        bound_event
        and action in ("BLOCK", "HOLD")
        and event["outcome"] == "NOT_FORWARDED"
        and event["verified_delivery"] is False
    ):
        state_label = "not_forwarded"

    if state is None and not (
        (action, reason) in (("HOLD", "analysis_unavailable"), ("BLOCK", "original_grade_restricted"))
        and state_label == "not_forwarded"
        and request["destination_id"] == DESTINATION_ID
        and all(request[key] is None for key in ScopeKey.model_fields)
        and decision["policy_version"] == POLICY_ID
        and not detail["analyses"]
        and not any(
            event[key] is not None
            for key in (
                "actual_recipient_scope_id",
                "payload_analysis_id",
                "payload_text_hash",
                "upstream_status",
            )
        )
    ):
        raise AuditNotFound("request_not_found")

    approved_analyses = []
    original_text = None
    forwarded_text = None
    final_grade = grade(decision.get("effective_grade"))
    difc = decision.get("difc") or {}
    if state is not None and (action, reason) in (
        ("ALLOW", "open_grade_allowed"),
        ("MASK", "replacement_approved"),
    ):
        mask_sources = {
            rule.replacement_source
            for rule in delivery.policy.original_masks
            if rule.registration == state.registration.name
        }
        masked = action == "MASK"
        variant = "masked" if masked else "original"
        binding = difc.get("replacement_analysis_id" if masked else "original_analysis_id")
        versions = difc.get("body_versions") or []
        final = versions[-1] if versions else {}
        candidates = [
            item
            for item in detail["analyses"]
            if item["variant"] == variant and item["analysis_id"] == binding
        ]
        if (
            len(candidates) == 1
            and binding == decision["analysis_id"] == final.get("analysis_id")
            and final.get("original_grade") == final.get("effective_grade") == "O"
        ):
            final_grade = "O"
            analysis = candidates[0]
            result = analysis["result"]
            prompt = result["input"]["text"]
            digest = text_digest(prompt)
            verified = AnalysisResult.model_validate_json(json.dumps(result))
            public_grade = classify(verified, delivery.classification)
            approved_id = _public_source(public_grade)
            if (approved_id in delivery.policy.public_source_ids
                    and (not masked or approved_id in mask_sources)
                    and result["status"] == "success" and analysis["text_hash"] == digest):
                if not masked:
                    original_text = prompt
                if (
                    bound_event
                    and event["verified_delivery"] is True
                    and event["outcome"] == "UPSTREAM_RESPONDED"
                    and event["upstream_status"] == 200
                    and event["actual_recipient_scope_id"] == state.scope.recipient_scope_id
                    and event["payload_analysis_id"] == binding
                    and event["payload_text_hash"] == digest
                ):
                    recorded = delivery.ledger.accepted(state.scope).get(event["event_id"])
                    expected = Chat(
                        prompt=prompt, conversation_id=state.registration.conversation_id
                    ).wire()
                    if (
                        recorded
                        and recorded["request_id"] == request["request_id"]
                        and recorded["source_id"] == approved_id
                        and recorded["body"] == expected
                        and recorded["wire_hash"] == wire_digest(expected)
                        and TransmissionIngest.model_validate_json(
                            json.dumps(recorded["transmission"])
                        )
                        == TransmissionIngest.model_validate_json(json.dumps(event))
                    ):
                        forwarded_text = prompt
                        state_label = "confirmed"
                        if public_grade.recommended_grade == "O" and not public_grade.review_required:
                            approved_analyses = [{
                                **_fields(analysis, "analysis_id", "variant", "text_hash", "result"),
                                "classifications": [public_grade.model_dump(mode="json")],
                                "risk_assessments": [],
                            }]

    # A combination block restricts transmission to the external recipient, not
    # display of an independently approved synthetic O-grade original locally.
    # Never project restricted originals, replacement attempts, or derived C data.
    if (
        state is not None
        and action == "BLOCK"
        and reason == "combination_grade_restricted"
        and state_label == "not_forwarded"
        and decision.get("policy_version") == POLICY_ID
        and decision.get("original_grade") == "O"
        and decision.get("effective_grade") == "C"
        and difc.get("replacement_analysis_id") is None
        and not any(event.get(key) is not None for key in (
            "actual_recipient_scope_id", "payload_analysis_id", "payload_text_hash", "upstream_status"
        ))
    ):
        binding = difc.get("original_analysis_id")
        versions = difc.get("body_versions") or []
        candidates = [item for item in detail["analyses"]
                      if item["variant"] == "original" and item["analysis_id"] == binding]
        if (
            binding is not None
            and binding == decision.get("analysis_id")
            and len(versions) == len(candidates) == 1
            and versions[0].get("body_version") == 1
            and versions[0].get("analysis_id") == binding
            and versions[0].get("original_grade") == "O"
            and versions[0].get("effective_grade") == "C"
        ):
            analysis = candidates[0]
            verified = AnalysisResult.model_validate_json(json.dumps(analysis["result"]))
            context = verified.input.context.model_dump(mode="json")
            prompt = verified.input.text
            if (
                str(verified.metadata.analysis_id) == binding
                and analysis["text_hash"] == text_digest(prompt)
                and context["direction"] == "input"
                and all(context.get(key) == request[key] for key in (
                    "request_id", "organization_id", "principal_id", "session_id", "destination_id"
                ))
                and _public_source(classify(verified, delivery.classification))
                    in delivery.policy.public_source_ids
            ):
                original_text = prompt

    projected_decisions = []
    if decision:
        fields = _fields(
            decision,
            "decision_id",
            "analysis_id",
            "policy_version",
            "created_at",
            "original_grade",
            "effective_grade",
        )
        fields.update(action=action, reason_code=reason or "unconfirmed")
        projected_decisions.append(fields)
    projected_events = []
    if bound_event:
        projected = _fields(
            event,
            "event_id",
            "attempt_id",
            "decision_id",
            "outcome",
            "upstream_status",
            "observed_at",
        )
        projected["verified_delivery"] = state_label == "confirmed"
        if state_label == "unconfirmed":
            projected["outcome"] = "UPSTREAM_UNCONFIRMED"
        projected_events.append(projected)

    return {
        "request": _fields(
            request,
            "request_id",
            "organization_id",
            "principal_id",
            "session_id",
            "recipient_scope_id",
            "destination_id",
            "created_at",
        ),
        "analyses": approved_analyses,
        "graph_review": (
            delivery.ledger.graph_summary(state.scope, request["request_id"])
            if state is not None and delivery.policy.graph is not None else None
        ),
        "decisions": projected_decisions,
        "transmission_events": projected_events,
        "exposure": {
            "confirmed": int(state_label == "confirmed"),
            "uncertain": int(bool(decision) and state_label == "unconfirmed"),
            "issues": [],
        },
        "demo_message": {
            "request_text": original_text,
            "forwarded_text": forwarded_text,
            "delivery": state_label,
            "action": action,
            "reason_code": reason,
            "original_grade": grade(decision.get("original_grade")),
            "final_grade": final_grade,
        },
    }
