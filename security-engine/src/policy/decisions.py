from datetime import UTC, datetime

from schemas.decisions import (
    Action,
    DecisionOutcome,
    DecisionResponse,
    Grade,
    ReanalysisRequired,
)
from schemas.secore import SecoreBody, SecoreSubmission
from transformation.masking import mask_prompt

POLICY_ID = "difc-local-v1"
SEND_PERMISSION = "external_llm.send"


def _outcome(
    body: SecoreBody,
    action: Action,
    reason: str,
    effective: Grade | None = None,
    masked_prompt: str | None = None,
) -> DecisionOutcome:
    return DecisionOutcome(
        response=DecisionResponse(action=action, reason_code=reason, masked_prompt=masked_prompt),
        analysis_id=body.classification.analysis_id,
        original_grade=body.classification.recommended_grade,
        effective_grade=effective,
    )


def _assess(body: SecoreBody, now: datetime, allow_synthetic: bool) -> DecisionOutcome:
    classified = body.classification
    base = classified.recommended_grade
    risk = body.risk_assessment
    error = risk.trust_error(now, allow_synthetic)
    if error is not None:
        if base in ("S", "C"):
            return _outcome(body, "BLOCK", "original_grade_restricted")
        return _outcome(body, "HOLD", error)

    current_grade, evidence_error = risk.current_grade(body.text_sha256, len(body.prompt))
    if current_grade in ("S", "C"):
        strongest = "C" if "C" in (base, current_grade) else "S"
        return _outcome(body, "BLOCK", "current_body_grade_restricted", strongest)
    if base in ("S", "C"):
        effective = risk.effective_grade(base) if evidence_error is None else None
        return _outcome(body, "BLOCK", "original_grade_restricted", effective)
    if evidence_error is not None:
        return _outcome(body, "HOLD", evidence_error)
    if classified.analysis_status != "success" or classified.review_required or base is None:
        return _outcome(body, "HOLD", "analysis_incomplete")

    effective = risk.effective_grade(base)
    if effective is None:
        return _outcome(body, "HOLD", "risk_assessment_unverified")
    if effective == "C":
        return _outcome(body, "BLOCK", "combination_grade_restricted", effective)
    if effective == "S":
        return _outcome(body, "HOLD", "mask_required", effective)
    return _outcome(body, "ALLOW", "open_grade_allowed", effective)


def decide(
    submission: SecoreSubmission,
    allowed_destinations: frozenset[str],
    *,
    allow_synthetic: bool = False,
) -> DecisionOutcome | ReanalysisRequired:
    original = submission.original
    if submission.destination_id not in allowed_destinations:
        return _outcome(original, "BLOCK", "destination_denied")
    if submission.permissions is not None and SEND_PERMISSION not in submission.permissions:
        return _outcome(original, "BLOCK", "permission_denied")

    now = datetime.now(UTC)
    result = _assess(original, now, allow_synthetic)
    if result.response.action == "BLOCK":
        return result
    if submission.permissions is None:
        return _outcome(original, "HOLD", "permission_unverified", result.effective_grade)
    if result.response.reason_code != "mask_required":
        if submission.replacement is not None and result.response.action == "ALLOW":
            raise ValueError("unexpected replacement for an unrestricted original body")
        return result

    if not original.mask_targets:
        return _outcome(original, "HOLD", "mask_targets_missing", result.effective_grade)
    masked = mask_prompt(original.prompt, original.mask_targets)
    if masked is None:
        return _outcome(original, "HOLD", "mask_targets_invalid", result.effective_grade)

    replacement = submission.replacement
    if replacement is None:
        return ReanalysisRequired(
            request_id=submission.request_id,
            original_analysis_id=original.classification.analysis_id,
            body_version=2,
            prompt=masked,
        )
    if replacement.prompt != masked:
        raise ValueError("replacement analysis is not bound to the exact masked body")
    result = _assess(replacement, now, allow_synthetic)
    if result.response.action == "ALLOW":
        return _outcome(replacement, "MASK", "replacement_approved", result.effective_grade, masked)
    if result.response.reason_code == "mask_required":
        return _outcome(replacement, "HOLD", "replacement_still_sensitive", result.effective_grade)
    return result
