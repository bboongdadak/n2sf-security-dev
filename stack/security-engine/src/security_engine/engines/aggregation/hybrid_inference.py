"""Asynchronous local semantic proposals with independent rule verification."""

import asyncio
from dataclasses import dataclass, field
from hashlib import sha256
from threading import RLock
from time import monotonic
from weakref import ReferenceType, ref

from pydantic import ValidationError

from security_engine.core.llm import (
    LLMClient,
    LLMError,
    LLMGenerationInterruptedError,
    LLMMetadata,
    LLMResponseError,
    LLMTimeoutError,
)
from security_engine.core.models import (
    CoverageStatus,
    IdentityAuthoritySnapshot,
    PendingExposure,
    ScopeKey,
)

from ._graph_models import GraphIssue, KnowledgeGraphSnapshot
from ._graph_projection import Projection, coverage_status
from ._inference_models import (
    ClaimValidity,
    InferenceIssue,
    InferenceLimits,
    InferenceResult,
    RuleRegistry,
)
from ._inference_search import WorkBudget, WorkLimit
from ._semantic_context import PromptContext, prepare_context
from ._semantic_models import (
    HybridInferenceResult,
    SemanticIssue,
    SemanticLimits,
    SemanticMetrics,
    SemanticResponse,
)
from ._semantic_validation import Verified, verify_response
from .knowledge_graph import KnowledgeGraphRetriever
from .rule_inference import DEFAULT_INFERENCE_REGISTRY, RuleInferenceEngine, _validity


class _Deadline(Exception):
    pass


@dataclass(frozen=True, slots=True)
class _IssuedHybrid:
    result: ReferenceType[HybridInferenceResult]
    digest: bytes


def _issuance_digest(result: HybridInferenceResult) -> bytes:
    return sha256(result.model_dump_json().encode()).digest()


class _SemanticBudget(WorkBudget):
    def __init__(self, maximum: int, deadline: float) -> None:
        super().__init__(maximum)
        self._deadline = deadline

    def take(self, count: int = 1) -> None:
        if monotonic() >= self._deadline:
            raise _Deadline
        super().take(count)


@dataclass(slots=True, repr=False)
class _Run:
    started: float
    deadline: float
    issues: set[SemanticIssue] = field(default_factory=set)
    graph_issues: tuple[GraphIssue, ...] = ()
    selection_seconds: float = 0.0
    estimated_tokens: int | None = None
    calls: int = 0
    metadata: LLMMetadata | None = None

    def remaining(self) -> float:
        return self.deadline - monotonic()

    def result(
        self, rules: InferenceResult, verified: Verified | None = None
    ) -> HybridInferenceResult:
        view = rules.snapshot.combined or rules.snapshot.history
        coverage = (
            coverage_status(view, extra_gap=bool(self.issues))
            if rules.coverage is CoverageStatus.COMPLETE and self.issues
            else rules.coverage
        )
        metadata = self.metadata
        return HybridInferenceResult.model_construct(
            rules=rules,
            hypotheses=tuple(verified.hypotheses) if verified is not None else (),
            matches=tuple(verified.matches) if verified is not None else (),
            counterevidence=tuple(verified.counterevidence) if verified is not None else (),
            rejected=tuple(verified.rejected) if verified is not None else (),
            coverage=coverage,
            issues=tuple(sorted(self.issues)),
            graph_search_issues=self.graph_issues,
            metrics=SemanticMetrics(
                calls=self.calls,
                estimated_input_tokens=self.estimated_tokens,
                input_tokens=metadata.input_tokens if metadata is not None else None,
                output_tokens=metadata.output_tokens if metadata is not None else None,
                model=metadata.model if metadata is not None else None,
                llm_elapsed_seconds=metadata.elapsed_seconds if metadata is not None else None,
                elapsed_seconds=monotonic() - self.started,
                selection_seconds=self.selection_seconds,
            ),
        )


class HybridInferenceEngine:
    """Use an internal LLM as a proposal source over an issued graph snapshot.

    Production callers supply the existing local OllamaClient. The client and
    the evidence store are caller-owned, and the engine performs no tool calls.
    """

    def __init__(
        self,
        retriever: KnowledgeGraphRetriever,
        client: LLMClient,
        *,
        registry: RuleRegistry | None = None,
        rule_limits: InferenceLimits | None = None,
        limits: SemanticLimits | None = None,
    ) -> None:
        self._retriever = retriever
        self._client = client
        self._registry = (
            RuleRegistry.model_validate(registry)
            if registry is not None
            else DEFAULT_INFERENCE_REGISTRY
        )
        self._limits = (
            SemanticLimits.model_validate(limits) if limits is not None else SemanticLimits()
        )
        self._rules = RuleInferenceEngine(retriever, registry=self._registry, limits=rule_limits)
        self._issued: dict[int, _IssuedHybrid] = {}
        self._lock = RLock()

    async def evaluate(
        self,
        scope: ScopeKey | None,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
        validity: tuple[ClaimValidity, ...] = (),
    ) -> HybridInferenceResult:
        run = self._start()
        snapshot = self._retriever.build(scope, authority=authority, current=current)
        return await self._infer(run, snapshot, authority, current, validity)

    async def infer(
        self,
        snapshot: KnowledgeGraphSnapshot,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
        validity: tuple[ClaimValidity, ...] = (),
    ) -> HybridInferenceResult:
        return await self._infer(self._start(), snapshot, authority, current, validity)

    async def _infer(self, run, snapshot, authority, current, validity) -> HybridInferenceResult:
        rules = self._rules.infer(snapshot, authority=authority, current=current, validity=validity)
        projection = self._retriever._inference_projection(snapshot)
        if rules.snapshot is not snapshot:
            if InferenceIssue.STALE_SNAPSHOT in rules.issues:
                run.issues.add(SemanticIssue.STALE_SNAPSHOT)
            else:
                run.issues.add(SemanticIssue.GRAPH_UNAVAILABLE)
            return run.result(rules)

        verified = None
        if projection is None or projection.combined is None or current is None:
            run.issues.add(SemanticIssue.GRAPH_UNAVAILABLE)
        elif run.remaining() <= 0:
            run.issues.add(SemanticIssue.DEADLINE)
        elif self._limits.max_calls == 0:
            run.issues.add(SemanticIssue.CALL_LIMIT)
        else:
            budget = _SemanticBudget(self._limits.max_work_items, run.deadline)
            selected_at = monotonic()
            retrieved = self._retriever.retrieve(snapshot, authority=authority, current=current)
            run.graph_issues = retrieved.issues
            if retrieved.issues:
                run.issues.add(SemanticIssue.GRAPH_SEARCH_LIMIT)
            validity_issues = set()
            try:
                times = {}
                if validity and not projection.repeated_current:
                    budget.take(len(validity))
                    times = _validity(
                        projection.combined, frozenset(validity), budget, validity_issues
                    )
                context = prepare_context(
                    self._retriever,
                    retrieved,
                    projection,
                    current,
                    self._registry,
                    self._limits,
                    times,
                    budget,
                    run.issues,
                )
            except WorkLimit:
                run.issues.add(SemanticIssue.WORK_LIMIT)
                context = PromptContext()
            except _Deadline:
                run.issues.add(SemanticIssue.DEADLINE)
                context = PromptContext()
            run.selection_seconds = monotonic() - selected_at
            run.estimated_tokens = context.estimated_tokens
            if not self._rules.is_current(
                rules, authority=authority, current=current, validity=validity
            ):
                return self._stale(run, snapshot, rules)
            if run.remaining() <= 0:
                run.issues.add(SemanticIssue.DEADLINE)
            elif context.request is not None:
                response = await self._call(run, context)
                if not self._rules.is_current(
                    rules, authority=authority, current=current, validity=validity
                ):
                    return self._stale(run, snapshot, rules)
                if response is not None and response.proposals:
                    if validity_issues:
                        run.issues.add(SemanticIssue.VALIDITY_UNAVAILABLE)
                    try:
                        verified = verify_response(
                            response,
                            context,
                            projection,
                            rules,
                            self._registry,
                            times,
                            budget,
                            run.issues,
                        )
                    except WorkLimit:
                        run.issues.add(SemanticIssue.WORK_LIMIT)
                    except _Deadline:
                        run.issues.add(SemanticIssue.DEADLINE)
        if run.remaining() <= 0:
            run.issues.add(SemanticIssue.DEADLINE)
            verified = None
        if not self._rules.is_current(
            rules, authority=authority, current=current, validity=validity
        ):
            return self._stale(run, snapshot, rules)
        return self._issue(run.result(rules, verified))

    async def _call(self, run: _Run, context: PromptContext) -> SemanticResponse | None:
        assert context.request is not None
        remaining = run.remaining()
        if remaining <= 0:
            run.issues.add(SemanticIssue.DEADLINE)
            return None
        run.calls += 1
        try:
            async with asyncio.timeout(remaining):
                response = await self._client.generate(context.request, SemanticResponse)
            run.metadata = LLMMetadata.model_validate(response.metadata)
            output = SemanticResponse.model_validate(response.output)
        except (TimeoutError, LLMTimeoutError):
            run.issues.add(SemanticIssue.DEADLINE)
        except LLMGenerationInterruptedError:
            run.issues.add(SemanticIssue.GENERATION_INTERRUPTED)
        except (LLMResponseError, ValidationError, AttributeError):
            run.issues.add(SemanticIssue.INVALID_RESPONSE)
        except LLMError:
            run.issues.add(SemanticIssue.MODEL_UNAVAILABLE)
        else:
            input_tokens, output_tokens = run.metadata.input_tokens, run.metadata.output_tokens
            if input_tokens is None or output_tokens is None:
                run.issues.add(SemanticIssue.USAGE_UNAVAILABLE)
            if (input_tokens is not None and input_tokens > self._limits.max_input_tokens) or (
                output_tokens is not None and output_tokens > self._limits.max_output_tokens
            ):
                run.issues.add(SemanticIssue.TOKEN_LIMIT)
            else:
                return output
        return None

    def _start(self) -> _Run:
        started = monotonic()
        return _Run(started, started + self._limits.timeout_seconds)

    def _stale(self, run, snapshot, rules) -> HybridInferenceResult:
        run.issues.add(SemanticIssue.STALE_SNAPSHOT)
        return run.result(
            self._rules._failed(
                snapshot, InferenceIssue.STALE_SNAPSHOT, work_items=rules.work_items
            )
        )

    def _issue(self, result: HybridInferenceResult) -> HybridInferenceResult:
        key = id(result)
        owner = ref(self)

        def clear(reference: ReferenceType[HybridInferenceResult]) -> None:
            engine = owner()
            if engine is not None:
                with engine._lock:
                    issued = engine._issued.get(key)
                    if issued is not None and issued.result is reference:
                        del engine._issued[key]

        digest = _issuance_digest(result)
        with self._lock:
            self._issued[key] = _IssuedHybrid(ref(result, clear), digest)
        return result

    def is_current(
        self,
        result: HybridInferenceResult,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
        validity: tuple[ClaimValidity, ...] = (),
    ) -> bool:
        """Validate issuance, current evidence, authority, and trusted claim validity."""
        with self._lock:
            issued = self._issued.get(id(result))
            if issued is None or issued.result() is not result:
                return False
        return self._rules.is_current(
            result.rules, authority=authority, current=current, validity=validity
        )

    def _verified_risk_context(
        self,
        result: HybridInferenceResult,
        *,
        authority: IdentityAuthoritySnapshot | None,
        current: PendingExposure,
        validity: tuple[ClaimValidity, ...],
    ) -> tuple[Projection, RuleRegistry] | None:
        """Open the issued graph for bounded revalidation of individual proof occurrences."""
        if not self.is_current(result, authority=authority, current=current, validity=validity):
            return None
        with self._lock:
            issued = self._issued.get(id(result))
        try:
            authentic = issued is not None and issued.digest == _issuance_digest(result)
        except (AttributeError, TypeError, ValueError):
            return None
        if not authentic:
            return None
        projection = self._retriever._inference_projection(result.rules.snapshot)
        if projection is None or projection.current is None or projection.combined is None:
            return None
        return projection, self._registry
