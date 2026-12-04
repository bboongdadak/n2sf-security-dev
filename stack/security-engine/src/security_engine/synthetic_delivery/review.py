"""Project private admin records into an opt-in synthetic dashboard view."""

from uuid import UUID

from fastapi import FastAPI, HTTPException

from security_engine.engines.classification import ClassificationPolicy
from security_engine.storage.admin import AuditNotFound, text_digest

from .config import ClosedPolicy

ACTIONS = frozenset(("ALLOW", "MASK", "BLOCK", "HOLD", "PENDING"))
GRADES = frozenset(("C", "S", "O"))
REASONS = frozenset(
    (
        "open_grade_allowed",
        "replacement_approved",
        "original_grade_restricted",
        "combination_grade_restricted",
        "analysis_unavailable",
        "analysis_incomplete",
        "analysis_inconsistent",
        "context_unverified",
        "permission_denied",
        "destination_denied",
        "mask_targets_missing",
        "replacement_still_sensitive",
    )
)


def grade(value: str | None) -> str | None:
    return value if value in GRADES else None


def summary(detail: dict, replacements: dict[str, str]) -> dict:
    request = detail["request"]
    decisions = detail["decisions"]
    decision = decisions[-1] if decisions else {}
    action = decision.get("action")
    action = action if action in ACTIONS else "PENDING"
    reason = decision.get("reason_code")
    reason = reason if reason in REASONS else None
    events = [
        row
        for row in detail["transmission_events"]
        if row["decision_id"] == decision.get("decision_id")
    ]
    confirmed = [
        row for row in events if row["verified_delivery"] and row["outcome"] == "UPSTREAM_RESPONDED"
    ]
    original = grade(decision.get("original_grade"))
    final = grade(decision.get("effective_grade"))
    replacement_text = None
    difc = decision.get("difc") or {}
    versions = difc.get("body_versions") or []
    replacement_id = difc.get("replacement_analysis_id")
    body_version = versions[-1] if versions else {}
    if action == "MASK":
        final = grade(body_version.get("effective_grade")) if replacement_id else None
        if reason == "replacement_approved" and final == "O":
            for receipt in confirmed:
                if receipt["payload_analysis_id"] == replacement_id:
                    replacement_text = replacements.get(receipt["payload_text_hash"])
                    if replacement_text is not None:
                        break
    if reason == "combination_grade_restricted":
        combination = "detected"
    elif reason == "open_grade_allowed":
        combination = "clear"
    elif action == "MASK" and original == "S" and reason == "replacement_approved":
        combination = "replacement_clear" if final == "O" else "unconfirmed"
    else:
        combination = "unconfirmed"
    return {
        "request_id": request["request_id"],
        "created_at": request["created_at"],
        "action": action,
        "reason": reason,
        "original_grade": original,
        "final_grade": final,
        "combination": combination,
        "verified_delivery": bool(confirmed),
        "not_forwarded": any(row["outcome"] == "NOT_FORWARDED" for row in events),
        "masked_text": replacement_text,
    }


def add_review_routes(
    app: FastAPI, policy: ClosedPolicy, classification: ClassificationPolicy
) -> None:
    store = app.state.store
    approved_ids = {rule.replacement_source for rule in policy.original_masks}
    replacements = {
        text_digest(entry.text): entry.text
        for entry in classification.public_approvals
        if entry.rule_id in approved_ids
    }

    @app.get("/api/demo/summary")
    def list_summaries():
        rows = store.list_requests(limit=25)["items"]
        return {"items": [summary(store.detail(row["request_id"]), replacements) for row in rows]}

    @app.get("/api/demo/summary/{request_id}")
    def request_summary(request_id: UUID):
        try:
            return summary(store.detail(request_id), replacements)
        except AuditNotFound:
            raise HTTPException(status_code=404, detail="request_not_found") from None
