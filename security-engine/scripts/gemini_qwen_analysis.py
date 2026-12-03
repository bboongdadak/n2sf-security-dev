"""Classify a supported browser submission locally before releasing its transmission decision."""

import asyncio
import json
import os
from datetime import UTC, datetime
from time import perf_counter
from uuid import UUID, uuid4

from browser_destinations import BROWSER_ORIGINS
from gemini_combination import CombinationReviewer
from gemini_ollama_runtime import GeminiModelWarmup
from pydantic import BaseModel

from schemas.decisions import DecisionRequest, DecisionResponse
from security_engine.api.admin_policy import can_review_classification
from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import (
    LLMClient,
    LLMConnectionError,
    LLMError,
    LLMGenerationInterruptedError,
    LLMHTTPError,
    LLMRequest,
    LLMResponse,
    LLMResponseError,
    LLMServerVersionError,
    LLMTimeoutError,
    OllamaSettings,
)
from security_engine.core.models import (
    AnalysisResult,
    InputContext,
    InputData,
    InputDirection,
)
from security_engine.engines.classification import (
    ClassificationPolicy,
    ClassificationResult,
    SecurityGrade,
    classify,
)
from security_engine.storage.admin import AdminStore, AuditConflict, admin_request_id, text_digest

ANALYSIS_TIMEOUT = 20


def model_settings(model: str | None) -> OllamaSettings:
    settings = OllamaSettings.from_env()
    if model is None and "LLM_MODEL" not in os.environ:
        model = "qwen3:1.7b-q4_K_M"
    if model is not None:
        settings = OllamaSettings.model_validate({**settings.model_dump(), "model": model})
    if settings.model.split(":", 1)[0].lower() != "qwen3":
        raise ValueError("select an installed local qwen3 model")
    return settings


class ObservedModelCall:
    """The analyzer can recover facts even when the LLM is offline. Track actual returns."""

    def __init__(self, client: LLMClient, model: str) -> None:
        self.client = client
        self.model = model
        self.responded = False
        self.failure: str | None = None

    async def generate[T: BaseModel](
        self, request: LLMRequest, response_model: type[T]
    ) -> LLMResponse[T]:
        if self.failure is not None:
            # The analyzer handles errors per window. A failed job can be retried as a whole.
            raise LLMConnectionError()
        try:
            response = await self.client.generate(request, response_model)
            if response.metadata.model != self.model:
                raise LLMResponseError("envelope")
        except LLMError as exc:
            if isinstance(exc, LLMServerVersionError):
                self.failure = "model_version_mismatch"
            elif isinstance(exc, LLMHTTPError) and exc.status_code == 404:
                self.failure = "model_not_installed"
            elif isinstance(exc, LLMTimeoutError):
                self.failure = "analysis_timeout"
            elif isinstance(exc, (LLMResponseError, LLMGenerationInterruptedError)):
                self.failure = "invalid_model_response"
            elif isinstance(exc, LLMConnectionError):
                self.failure = "model_unavailable"
            else:
                self.failure = "analysis_failed"
            raise
        self.responded = True
        return response

    async def aclose(self) -> None:
        # The app owns the shared client; individual requests must not close it.
        pass


class ModelAnalysisFailure(Exception):
    """A bounded error code safe for the audit DB and browser."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class BrowserQwenAnalysis:
    def __init__(
        self,
        store: AdminStore,
        client: LLMClient,
        model: str,
        policy: ClassificationPolicy,
        combined: CombinationReviewer | None = None,
        *,
        warmup: GeminiModelWarmup | None = None,
    ) -> None:
        self.store = store
        self.client = client
        self.model = model
        self.policy = policy
        self.combined = combined
        self.warmup = warmup
        self.provider_name = combined.name if combined is not None else None
        self.tasks: dict[UUID, tuple[str, asyncio.Task[DecisionResponse]]] = {}

    async def analyze(
        self,
        rid: UUID,
        prompt: str,
        destination_id: str = "gemini.google.com",
        *,
        policy: ClassificationPolicy | None = None,
    ) -> tuple[AnalysisResult, ClassificationResult]:
        if not prompt.strip() or len(prompt) > 8192:
            raise ModelAnalysisFailure("unsupported_input")
        policy = policy or self.policy
        observed = ObservedModelCall(self.client, self.model)
        source = InputData(
            input_id=uuid4(),
            context=InputContext(
                request_id=rid,
                direction=InputDirection.INPUT,
                organization_id=policy.organization_id,
                destination_id=destination_id,
                received_at=datetime.now(UTC),
            ),
            text=prompt,
        )
        result = await InformationAnalyzer(observed).analyze(source)
        if observed.failure is not None or not observed.responded:
            raise ModelAnalysisFailure(observed.failure or "unsupported_input")
        return result, classify(result, policy)

    async def decide(
        self, request: DecisionRequest, *, observation_grant: str | None = None
    ) -> DecisionResponse:
        provider = BROWSER_ORIGINS.get(request.destination)
        if provider is None:
            return DecisionResponse(action="BLOCK", reason_code="destination_denied")
        deadline = asyncio.get_running_loop().time() + ANALYSIS_TIMEOUT
        rid = admin_request_id(request.request_id)
        configured, transfer = await asyncio.to_thread(
            self.store.browser_policy_snapshot, self.policy.organization_id
        )
        policy = (
            ClassificationPolicy.model_validate_json(json.dumps(configured))
            if configured
            else self.policy
        )
        transfer_mode = (
            transfer["destinations"].get(provider, "team_policy") if transfer else "team_policy"
        )
        fingerprint = text_digest(
            json.dumps(
                {
                    "request": request.model_dump(mode="json"),
                    "classifier_policy": text_digest(policy.model_dump_json()),
                    **(
                        {"transfer_policy": transfer["version"], "transfer_mode": transfer_mode}
                        if transfer
                        else {}
                    ),
                    "combined": self.combined is not None,
                    "provider": self.provider_name,
                    "model": self.model,
                },
                sort_keys=True,
                ensure_ascii=True,
                separators=(",", ":"),
            )
        )
        # Replays return the committed decision even after a service restart.
        replay = await asyncio.to_thread(
            self.store.gemini_enforcement_replay,
            request.request_id,
            fingerprint,
            prompt=request.prompt,
            provider=provider,
        )
        if replay is not None:
            return replay
        existing = self.tasks.get(rid)
        if existing is not None:
            if existing[0] != fingerprint:
                raise AuditConflict("browser_input_conflict")
            return await asyncio.shield(existing[1])
        # The team client serializes model calls. Waiting behind another send can use
        # an entire interactive deadline before inference even starts.
        if self.warmup is not None and not self.warmup.ready:
            error = self.warmup.error_code or "model_warming"
            reason = (
                "qwen_model_warming" if error == "model_warming" else "qwen_analysis_unavailable"
            )
            return await self._save(
                request,
                fingerprint,
                DecisionResponse(action="HOLD", reason_code=reason),
                error_code=error,
                observation_grant=observation_grant,
            )
        if self.tasks:
            return await self._save(
                request,
                fingerprint,
                DecisionResponse(action="HOLD", reason_code="qwen_analysis_busy"),
                error_code="analysis_busy",
                observation_grant=observation_grant,
            )
        task = asyncio.create_task(
            self._evaluate(
                request, rid, fingerprint, deadline, observation_grant, policy, transfer_mode
            )
        )
        self.tasks[rid] = (fingerprint, task)
        task.add_done_callback(lambda _: self.tasks.pop(rid, None))
        # Another connection may be waiting on the same id. Cancelling a browser fetch does
        # not authorize a transmission and does not cancel the evidence record.
        return await asyncio.shield(task)

    async def _save(
        self, request: DecisionRequest, fingerprint: str, response: DecisionResponse, **evidence
    ) -> DecisionResponse:
        return await asyncio.to_thread(
            self.store.record_gemini_enforcement,
            request_id=request.request_id,
            provider=BROWSER_ORIGINS[request.destination],
            request_fingerprint=fingerprint,
            prompt_digest=text_digest(request.prompt),
            prompt=request.prompt,
            model=self.model,
            response=response,
            **evidence,
        )

    async def _evaluate(
        self,
        request: DecisionRequest,
        rid: UUID,
        fingerprint: str,
        deadline: float,
        observation_grant: str | None,
        policy: ClassificationPolicy,
        transfer_mode: str,
    ) -> DecisionResponse:
        started = perf_counter()
        evidence = {}
        try:
            async with asyncio.timeout_at(deadline):
                provider = BROWSER_ORIGINS[request.destination]
                analysis, grade = await self.analyze(rid, request.prompt, provider, policy=policy)
                evidence.update(analysis=analysis, classification=grade)
                if grade.recommended_grade is SecurityGrade.C:
                    response = DecisionResponse(action="BLOCK", reason_code="qwen_confidential")
                elif grade.recommended_grade is SecurityGrade.S:
                    response = DecisionResponse(
                        action="BLOCK", reason_code="qwen_sensitive_blocked"
                    )
                elif transfer_mode in ("block", "hold"):
                    response = DecisionResponse(
                        action="BLOCK" if transfer_mode == "block" else "HOLD",
                        reason_code=f"organization_destination_{transfer_mode}",
                    )
                elif not can_review_classification(grade):
                    response = DecisionResponse(
                        action="HOLD", reason_code="qwen_classification_unresolved"
                    )
                elif self.combined is None:
                    reason = (
                        "qwen_combination_provider_missing"
                        if grade.recommended_grade is None
                        else "qwen_combination_unverified"
                    )
                    response = DecisionResponse(action="HOLD", reason_code=reason)
                else:
                    # A configured combined-information policy must confirm the exact body.
                    result = await self.combined.evaluate(
                        request,
                        analysis,
                        grade,
                        lambda body: self.analyze(rid, body, provider, policy=policy),
                    )
                    response = result.decision
                    evidence.update(
                        replacement_analysis=result.replacement_analysis,
                        replacement_classification=result.replacement_classification,
                        reviewed_original_grade=result.reviewed_original_grade,
                        effective_grade=result.effective_grade,
                        replacement_effective_grade=result.replacement_effective_grade,
                        risk_analysis_ids=result.risk_analysis_ids,
                        mask_spans=result.mask_spans,
                    )
        except Exception as exc:
            if isinstance(exc, ModelAnalysisFailure):
                code = exc.code
            elif isinstance(exc, TimeoutError):
                code = "analysis_timeout"
            else:
                code = "analysis_failed"
            if code == "analysis_timeout":
                reason = "qwen_analysis_timeout"
            elif evidence:
                reason = "qwen_combination_unverified"
            else:
                reason = "qwen_analysis_unavailable"
            response = DecisionResponse(action="HOLD", reason_code=reason)
            if not evidence:
                evidence["error_code"] = code
        return await self._save(
            request,
            fingerprint,
            response,
            processing_ms=int((perf_counter() - started) * 1000),
            observation_grant=observation_grant,
            **evidence,
        )

    async def close(self) -> None:
        active = [task for _, task in self.tasks.values()]
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)
