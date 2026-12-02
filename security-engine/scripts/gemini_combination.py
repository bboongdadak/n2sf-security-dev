"""Enforce browser combination decisions using evidence issued by the trusted team provider."""

import logging
import os
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from importlib import import_module

from browser_destinations import BROWSER_ORIGINS

from schemas.decisions import (
    BoundAnalysis,
    DecisionRequest,
    DecisionResponse,
    Grade,
    RequestContext,
)
from security_engine.api.admin_policy import can_review_classification
from security_engine.core.models import AnalysisResult
from security_engine.engines.classification import ClassificationResult
from security_engine.storage.admin import admin_request_id
from transformation.masking import mask_prompt

type ReviewedBody = tuple[AnalysisResult, ClassificationResult]
type ReviewProvider = Callable[
    [DecisionRequest, int, AnalysisResult, ClassificationResult],
    Awaitable[tuple[RequestContext, BoundAnalysis] | None],
]
type Reanalyze = Callable[[str], Awaitable[ReviewedBody]]


@dataclass(frozen=True)
class CombinationOutcome:
    decision: DecisionResponse
    replacement_analysis: AnalysisResult | None = None
    replacement_classification: ClassificationResult | None = None
    mask_spans: tuple[tuple[int, int], ...] = ()
    effective_grade: Grade | None = None
    replacement_effective_grade: Grade | None = None
    risk_analysis_ids: tuple[str, ...] = ()
    reviewed_original_grade: Grade | None = None


def _withhold() -> CombinationOutcome:
    return CombinationOutcome(
        DecisionResponse(action="HOLD", reason_code="qwen_combination_unverified")
    )


def _mask_spans(text: str, targets: tuple[str, ...]) -> tuple[tuple[int, int], ...]:
    """Return the original code-point ranges visited by the team's exact-match masker."""
    if not targets or len(targets) > 128:
        return ()
    spans = set()
    for target in set(targets):
        start = text.find(target)
        if start < 0 or not target.strip():
            return ()
        while start >= 0:
            spans.add((start, start + len(target)))
            start = text.find(target, start + 1)
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return tuple(merged)


class CombinationReviewer:
    """The configured producer authenticates identity, routing and recipient visibility."""

    def __init__(
        self,
        provider: ReviewProvider,
        *,
        name: str | None = None,
        legacy_gemini_only: bool = False,
    ) -> None:
        self.provider = provider
        self.name = name
        self.legacy_gemini_only = legacy_gemini_only

    @staticmethod
    def _matches_request(request: DecisionRequest, source: ReviewedBody) -> bool:
        analysis, classification = source
        ctx = analysis.input.context
        return (
            request.destination in BROWSER_ORIGINS
            and (request.conversation_id is None or bool(request.conversation_id.strip()))
            and ctx.request_id == admin_request_id(request.request_id)
            and ctx.destination_id == BROWSER_ORIGINS[request.destination]
            and ctx.direction.value == "input"
            and classification.analysis_id == analysis.metadata.analysis_id
            and classification.input_id == analysis.input.input_id
            and classification.analysis_status == analysis.status
        )

    async def _review(
        self, request: DecisionRequest, version: int, source: ReviewedBody
    ) -> tuple[RequestContext, BoundAnalysis] | None:
        analysis, classification = source
        ctx = analysis.input.context
        if not self._matches_request(request, source) or analysis.status.value != "success":
            return None
        evidence = await self.provider(request, version, analysis, classification)
        if evidence is None:
            return None
        authority, bound = evidence
        if not isinstance(authority, RequestContext) or not isinstance(bound, BoundAnalysis):
            return None
        result = bound.result
        if (
            authority.request_id != request.request_id
            or (
                request.conversation_id is not None
                and authority.conversation_id != request.conversation_id
            )
            or (ctx.principal_id is not None and ctx.principal_id != authority.principal_id)
            or (ctx.session_id is not None and ctx.session_id != authority.session_id)
            or result.principal_id != authority.principal_id
            or result.session_id != authority.session_id
            or result.request_id != request.request_id
            or result.destination_id != ctx.destination_id
            or result.schema_version != "0.1"
            or result.direction != "input"
            or result.analysis_id != str(analysis.metadata.analysis_id)
            or result.analysis_status != "success"
            or bound.body_version != version
            or bound.prompt != analysis.input.text
        ):
            return None
        return authority, bound

    @staticmethod
    def _restricted(bound: BoundAnalysis) -> bool:
        return bound.result.classification.original_grade in (
            "S",
            "C",
        ) or bound.confirmed_original_grade in ("S", "C")

    @staticmethod
    def _effective(bound: BoundAnalysis) -> Grade | None:
        grade = bound.result.classification
        risk = bound.result.combination_risk
        if (
            grade.original_grade != "O"
            or bound.confirmed_original_grade not in (None, "O")
            or grade.effective_grade is None
            or risk is None
            or risk.detected != (grade.effective_grade != "O")
        ):
            return None
        return grade.effective_grade

    async def evaluate(
        self,
        request: DecisionRequest,
        analysis: AnalysisResult,
        classification: ClassificationResult,
        analyze_replacement: Reanalyze,
    ) -> CombinationOutcome:
        if (
            (self.legacy_gemini_only and request.destination != "https://gemini.google.com")
            or analysis.input.text != request.prompt
            or not can_review_classification(classification)
        ):
            return _withhold()
        reviewed = await self._review(request, 1, (analysis, classification))
        if not reviewed:
            return _withhold()
        authority, original = reviewed
        if authority.permissions is not None and "external_llm.send" not in authority.permissions:
            return CombinationOutcome(
                DecisionResponse(action="BLOCK", reason_code="qwen_permission_denied")
            )
        effective = self._effective(original)
        ids = (original.result.analysis_id,)
        if effective == "C" or self._restricted(original):
            return CombinationOutcome(
                DecisionResponse(action="BLOCK", reason_code="qwen_combination_blocked"),
                effective_grade=effective,
                risk_analysis_ids=ids,
            )
        if effective not in ("O", "S"):
            return _withhold()
        reviewed_original = original.result.classification.original_grade
        if authority.permissions is None:
            return CombinationOutcome(
                DecisionResponse(action="HOLD", reason_code="qwen_combination_unverified"),
                effective_grade=effective,
                risk_analysis_ids=ids,
                reviewed_original_grade=reviewed_original,
            )
        if effective == "O":
            reason = (
                "qwen_unclassified_reviewed"
                if classification.recommended_grade is None
                else "qwen_public_approved"
            )
            return CombinationOutcome(
                DecisionResponse(action="ALLOW", reason_code=reason),
                effective_grade=effective,
                risk_analysis_ids=ids,
                reviewed_original_grade=reviewed_original,
            )
        spans = _mask_spans(request.prompt, original.mask_targets)
        masked = mask_prompt(request.prompt, original.mask_targets) if spans else None
        if not masked:
            return CombinationOutcome(
                DecisionResponse(action="HOLD", reason_code="qwen_mask_unverified"),
                effective_grade=effective,
                risk_analysis_ids=ids,
                reviewed_original_grade=reviewed_original,
            )
        fresh, grade = await analyze_replacement(masked)
        fresh_body = (
            fresh.input.text == masked
            and fresh.input.input_id != analysis.input.input_id
            and fresh.metadata.analysis_id != analysis.metadata.analysis_id
            and fresh.input.context.organization_id == analysis.input.context.organization_id
            and self._matches_request(request, (fresh, grade))
        )
        restricted = fresh_body and grade.recommended_grade in ("S", "C")
        checked = (
            await self._review(request, 2, (fresh, grade))
            if fresh_body and can_review_classification(grade)
            else None
        )
        replacement_grade = None
        if checked and checked[0] == authority:
            replacement_grade = self._effective(checked[1])
            restricted = replacement_grade == "C" or self._restricted(checked[1])
            ids += (checked[1].result.analysis_id,)
        if restricted:
            response = DecisionResponse(action="BLOCK", reason_code="qwen_combination_blocked")
        elif replacement_grade == "O":
            response = DecisionResponse(
                action="MASK", reason_code="qwen_combination_masked", masked_prompt=masked
            )
        else:
            response = DecisionResponse(action="HOLD", reason_code="qwen_mask_unverified")
        return CombinationOutcome(
            response,
            fresh if fresh_body else None,
            grade if fresh_body else None,
            spans if fresh_body else (),
            effective,
            replacement_grade,
            ids,
            reviewed_original_grade=reviewed_original,
        )


@asynccontextmanager
async def local_combination_reviewer() -> AsyncIterator[CombinationReviewer | None]:
    """Only server configuration can select the team's installed evidence producer."""
    setting = os.environ.get("N2SF_BROWSER_COMBINATION_PROVIDER")
    legacy_gemini_only = setting is None
    if legacy_gemini_only:
        setting = os.environ.get("N2SF_GEMINI_COMBINATION_PROVIDER")
    reviewer = None
    if setting:
        try:
            module, name = setting.split(":")
            if not name.isidentifier() or not all(
                part.isidentifier() for part in module.split(".")
            ):
                raise ValueError
            provider = getattr(import_module(module), name)
            if not callable(provider):
                raise ValueError
            reviewer = CombinationReviewer(
                provider, name=setting, legacy_gemini_only=legacy_gemini_only
            )
        except Exception:
            logging.getLogger(__name__).error(
                "Browser combination evidence producer is unavailable"
            )
    yield reviewer
