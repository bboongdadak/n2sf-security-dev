from collections.abc import Callable
from dataclasses import dataclass, field

from policy.mask_attempts import MAX_MASK_ATTEMPTS
from schemas.decisions import (
    Action,
    BoundAnalysis,
    DecisionOutcome,
    DecisionRecord,
    DecisionRequest,
    DecisionResponse,
    GeneralClassification,
    Grade,
    RequestContext,
)
from transformation.masking import mask_prompt

POLICY_ID = "difc-local-v1"
SYNTHETIC_ORIGINAL_MASK_POLICY_ID = "difc-synthetic-original-mask-v1"
ORIGINAL_MASK_REASON = "synthetic_original_mask_required"
DESTINATIONS = {"http://127.0.0.1:38004/chat": ("external-llm", "external_llm.send")}


@dataclass(frozen=True)
class _BodyDecision:
    action: Action
    reason_code: str
    original_grade: Grade | None = None
    effective_grade: Grade | None = None
    mask_targets: tuple[str, ...] = field(default=(), repr=False)


def _assess_body(
    analyze: Callable[[int, str], BoundAnalysis | None],
    version: int,
    prompt: str,
    context: RequestContext,
    destination_id: str,
    seen_analysis_ids: set[str],
    *,
    allow_original_mask: bool = False,
    allow_general: bool = False,
) -> _BodyDecision:
    try:
        bound = analyze(version, prompt)
    except Exception:
        # Provider errors may include the body or private analysis details.
        return _BodyDecision("HOLD", "analysis_unavailable")
    if not isinstance(bound, BoundAnalysis):
        return _BodyDecision("HOLD", "analysis_unavailable")

    result = bound.result
    if result.analysis_id in seen_analysis_ids:
        return _BodyDecision("HOLD", "analysis_reused")
    if (
        bound.body_version != version
        or bound.prompt != prompt
        or result.request_id != context.request_id
        or result.principal_id != context.principal_id
        or result.session_id != context.session_id
        or result.destination_id != destination_id
        or result.direction != "input"
        or result.schema_version != "0.1"
    ):
        return _BodyDecision("HOLD", "analysis_mismatch")
    seen_analysis_ids.add(result.analysis_id)

    confirmed = bound.confirmed_original_grade
    if result.analysis_status != "success":
        if confirmed in ("S", "C"):
            return _BodyDecision("BLOCK", "original_grade_restricted", confirmed)
        return _BodyDecision("HOLD", "analysis_incomplete", confirmed)

    original = result.classification.original_grade
    effective = result.classification.effective_grade
    risk = result.combination_risk
    if isinstance(result.classification, GeneralClassification):
        if confirmed in ("S", "C"):
            return _BodyDecision("BLOCK", "original_grade_restricted", confirmed)
        if effective in ("S", "C"):
            return _BodyDecision("BLOCK", "combination_grade_restricted", None, effective)
        if not allow_general or version != 1 or confirmed or effective or not risk or risk.detected:
            return _BodyDecision("HOLD", "analysis_inconsistent")
        return _BodyDecision("ALLOW", "general_query_allowed")
    if confirmed is not None and confirmed != original:
        restricted = confirmed if confirmed in ("S", "C") else original
        return _BodyDecision("BLOCK", "original_grade_restricted", restricted)
    if (
        allow_original_mask
        and version == 1
        and original == confirmed == "S"
        and effective is None
        and risk is None
        and bound.mask_targets
    ):
        return _BodyDecision("MASK", ORIGINAL_MASK_REASON, original, None, bound.mask_targets)
    if original in ("S", "C"):
        # The base grade is sufficient even if the combination check is missing.
        verified_effective = None
        if risk is not None and (
            effective == original or (original == "S" and effective == "C" and risk.detected)
        ):
            verified_effective = effective
        return _BodyDecision("BLOCK", "original_grade_restricted", original, verified_effective)
    if risk is None or effective is None:
        return _BodyDecision("HOLD", "analysis_incomplete", original)
    if risk.detected != (effective != "O"):
        return _BodyDecision("HOLD", "analysis_inconsistent", original)
    if effective == "C":
        return _BodyDecision("BLOCK", "combination_grade_restricted", original, effective)
    if effective == "S":
        return _BodyDecision(
            "MASK",
            "mask_required",
            original,
            effective,
            bound.mask_targets,
        )
    return _BodyDecision("ALLOW", "open_grade_allowed", original, effective)


def decide(
    request: DecisionRequest,
    context: RequestContext | None,
    analyze: Callable[[int, str], BoundAnalysis | None],
    *,
    reserve_mask_attempt: Callable[[str], int | None] | None = None,
    allow_original_mask: bool = False,
    allow_general: bool = False,
    destination_registry: dict[str, tuple[str, str]] | None = None,
    masker: Callable[[str, tuple[str, ...]], str | None] = mask_prompt,
) -> DecisionOutcome:
    original: _BodyDecision | None = None
    replacement: _BodyDecision | None = None
    body_version = 1

    def finish(
        action: Action, reason_code: str, masked_prompt: str | None = None
    ) -> DecisionOutcome:
        return DecisionOutcome(
            response=DecisionResponse(
                action=action, reason_code=reason_code, masked_prompt=masked_prompt
            ),
            record=DecisionRecord(
                request_id=request.request_id,
                policy_id=(
                    SYNTHETIC_ORIGINAL_MASK_POLICY_ID
                    if original and original.reason_code == ORIGINAL_MASK_REASON
                    else POLICY_ID
                ),
                action=action,
                reason_code=reason_code,
                original_body_version=1,
                original_grade=original.original_grade if original else None,
                effective_grade=original.effective_grade if original else None,
                replacement_body_version=body_version if replacement else None,
                replacement_original_grade=replacement.original_grade if replacement else None,
                replacement_effective_grade=replacement.effective_grade if replacement else None,
            ),
        )

    destination = (DESTINATIONS if destination_registry is None else destination_registry).get(request.destination)
    if destination is None:
        return finish("BLOCK", "destination_denied")
    destination_id, permission = destination
    if (
        not isinstance(context, RequestContext)
        or context.request_id != request.request_id
        or (
            request.conversation_id is not None
            and (
                not request.conversation_id.strip()
                or context.conversation_id != request.conversation_id
            )
        )
    ):
        return finish("HOLD", "context_unverified")
    if context.permissions is not None and permission not in context.permissions:
        return finish("BLOCK", "permission_denied")

    seen_analysis_ids: set[str] = set()
    original = _assess_body(
        analyze,
        body_version,
        request.prompt,
        context,
        destination_id,
        seen_analysis_ids,
        allow_original_mask=allow_original_mask and context.permissions is not None,
        allow_general=allow_general,
    )
    if original.action in ("BLOCK", "HOLD"):
        return finish(original.action, original.reason_code)
    if context.permissions is None:
        return finish("HOLD", "permission_unverified")
    if original.action == "ALLOW":
        return finish("ALLOW", original.reason_code)

    current = original
    prompt = request.prompt
    for attempt in range(1, MAX_MASK_ATTEMPTS + 1):
        if not current.mask_targets:
            reason = "replacement_still_sensitive" if replacement else "mask_targets_missing"
            return finish("HOLD", reason)

        ordinal = attempt
        if reserve_mask_attempt is not None:
            try:
                ordinal = reserve_mask_attempt(request.request_id)
            except Exception:
                return finish("HOLD", "mask_attempt_store_unavailable")
            if ordinal is None:
                return finish("HOLD", "mask_attempt_limit_reached")
            if type(ordinal) is not int or not body_version <= ordinal <= MAX_MASK_ATTEMPTS:
                return finish("HOLD", "mask_attempt_store_unavailable")

        masked = masker(prompt, current.mask_targets)
        if masked is None:
            return finish("HOLD", "mask_targets_invalid")
        body_version = ordinal + 1
        replacement = _assess_body(
            analyze, body_version, masked, context, destination_id, seen_analysis_ids
        )
        if replacement.action == "ALLOW":
            return finish("MASK", "replacement_approved", masked)
        if replacement.action != "MASK":
            return finish(replacement.action, replacement.reason_code)
        if ordinal == MAX_MASK_ATTEMPTS:
            break
        current = replacement
        prompt = masked
    return finish("HOLD", "mask_attempt_limit_reached")
