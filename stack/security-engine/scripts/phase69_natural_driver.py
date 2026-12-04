"""Replay one ordered sequence of synthetic inputs through the in-memory engines."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from time import monotonic_ns
from typing import TYPE_CHECKING, Annotated, Literal, Protocol, Self
from uuid import UUID

from pydantic import AfterValidator, AwareDatetime, Field, model_validator

from security_engine.core.extraction import AnalysisTrace, InformationAnalyzer
from security_engine.core.llm import LLMClient
from security_engine.core.models import (
    AnalysisResult,
    BaseSchema,
    EvidenceSnapshot,
    ExposureEvent,
    ExposureReceipt,
    ExposureState,
    IdentityAuthoritySnapshot,
    InputData,
    PendingExposure,
    ScopeKey,
)
from security_engine.engines.aggregation import (
    CandidateRetrievalResult,
    ClaimValidity,
    HybridInferenceEngine,
    HybridInferenceResult,
    InferenceResult,
    KnowledgeGraphRetriever,
    KnowledgeGraphSnapshot,
    RuleInferenceEngine,
    SemanticLimits,
)
from security_engine.engines.aggregation.risk.engine import RiskEngine
from security_engine.engines.aggregation.risk.ledger import (
    EvidenceVerificationError,
    InMemorySyntheticLedger,
    PolicyUnavailableError,
)
from security_engine.engines.aggregation.risk.models import (
    AssetReference,
    BusinessFunction,
    ExposureOccurrence,
    ExtentBinding,
    ExtentKind,
    InformationExtent,
    MandatoryCheck,
    OccurrenceKind,
    RiskAssessmentResult,
    VersionReference,
    text_digest,
)
from security_engine.engines.flow_control.synthetic import SyntheticFlowCheck, SyntheticFlowControl
from security_engine.storage import EvidenceStoreError, InMemoryEvidenceStore

if TYPE_CHECKING:
    from .phase69_claim_validity import ClaimValidityBridgeResult, ValidityGap
    from .phase69_semantic_candidates import CandidateComparison


def _as_utc(timestamp: datetime) -> datetime:
    try:
        return timestamp.astimezone(UTC)
    except OverflowError:
        raise ValueError("observation time must be representable in UTC") from None


type ObservationTime = Annotated[AwareDatetime, AfterValidator(_as_utc)]


class TransportOutcome(StrEnum):
    SENT_CONFIRMED = "sent_confirmed"
    HELD = "held"
    FAILED_BEFORE_SEND = "failed_before_send"
    RECEIPT_MISSING = "receipt_missing"


_OBSERVED_STATES = {
    TransportOutcome.SENT_CONFIRMED: ExposureState.SENT_CONFIRMED,
    TransportOutcome.HELD: ExposureState.BLOCKED,
    TransportOutcome.FAILED_BEFORE_SEND: ExposureState.BLOCKED,
    TransportOutcome.RECEIPT_MISSING: ExposureState.DELIVERY_UNKNOWN,
}


class ObservedTransport(BaseSchema):
    """An independently stipulated transport event with no sending side effect."""

    outcome: TransportOutcome
    event_id: UUID
    observed_at: ObservationTime
    actual_scope: ScopeKey | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _validate_observation(self) -> Self:
        if (self.actual_scope is not None) != (self.outcome is TransportOutcome.SENT_CONFIRMED):
            raise ValueError("only a confirmed send requires an observed actual scope")
        return self


class NaturalTurn(BaseSchema):
    input: InputData = Field(repr=False)
    scope: ScopeKey = Field(repr=False)
    operation_id: UUID
    stage_event_id: UUID
    staged_at: ObservationTime
    observed: ObservedTransport | None = None

    @model_validator(mode="after")
    def _validate_times(self) -> Self:
        received = self.input.context.received_at
        if received is not None and received > self.staged_at:
            raise ValueError("staging cannot precede input receipt")
        if self.observed is not None and self.observed.observed_at < self.staged_at:
            raise ValueError("transport observation cannot precede staging")
        return self


type InferenceContext = tuple[IdentityAuthoritySnapshot | None, tuple[ClaimValidity, ...]]
type ContextProvider = Callable[[PendingExposure, EvidenceSnapshot], InferenceContext]
type TurnStage = Literal["extraction", "semantic"]
type StageObserver = Callable[[int, TurnStage], None]
type StructuredOracle = Callable[[InputData], AnalysisResult]
type EvidenceProvider = Callable[
    [InMemorySyntheticLedger, RiskEngine, HybridInferenceResult, PendingExposure], ExtentBinding
]


class ClaimValidityProvider(Protocol):
    """Prepare trusted validity from the exact evidence of a staged turn."""

    def __call__(
        self, *, store: InMemoryEvidenceStore, pending: PendingExposure, history: EvidenceSnapshot
    ) -> "ClaimValidityBridgeResult": ...


@dataclass(frozen=True, slots=True)
class RiskSetup:
    """Caller-owned synthetic authority for one run and exact evidence for each attempt."""

    ledger_factory: Callable[[InMemoryEvidenceStore], InMemorySyntheticLedger]
    business: BusinessFunction
    prepare_evidence: EvidenceProvider


@dataclass(frozen=True, slots=True)
class StageLatencies:
    analysis_ns: int
    stage_ns: int
    history_query_ns: int
    authority_ns: int | None
    graph_build_ns: int
    diagnostic_candidate_query_ns: int | None
    hybrid_candidate_query_ns: int | None
    inference_ns: int
    evidence_preparation_ns: int | None
    risk_ns: int | None
    flow_ns: int | None
    before_outcome_ns: int
    outcome_write_ns: int | None
    comparison_ns: int | None = None
    claim_validity_preparation_ns: int | None = None

    @property
    def candidate_query_ns(self) -> int | None:
        if self.hybrid_candidate_query_ns is not None:
            return self.hybrid_candidate_query_ns
        return self.diagnostic_candidate_query_ns


@dataclass(frozen=True, slots=True)
class TurnResult:
    pending: PendingExposure = field(repr=False)
    extraction_trace: AnalysisTrace | None = field(repr=False)
    history_before: EvidenceSnapshot = field(repr=False)
    candidates: CandidateRetrievalResult = field(repr=False)
    rules: InferenceResult = field(repr=False)
    hybrid: HybridInferenceResult | None = field(repr=False)
    assessment: RiskAssessmentResult | None = field(repr=False)
    flow: SyntheticFlowCheck | None
    observed: ObservedTransport | None
    receipt: ExposureReceipt
    latencies: StageLatencies
    candidate_comparison: "CandidateComparison | None" = field(default=None, repr=False)
    candidate_comparison_error: Literal["comparison_failed"] | None = None
    claim_validity_annotation_count: int | None = None
    claim_validity_gaps: "tuple[tuple[ValidityGap, int], ...]" = ()


@dataclass(frozen=True, slots=True)
class SequenceResult:
    turns: tuple[TurnResult, ...] = field(repr=False)
    store: InMemoryEvidenceStore = field(repr=False)
    elapsed_ns: int

    @property
    def turn_iterations(self) -> int:
        return len(self.turns)


class _MeasuredGraphRetriever(KnowledgeGraphRetriever):
    retrieval: tuple[CandidateRetrievalResult, int] | None = None

    def retrieve(
        self,
        snapshot: KnowledgeGraphSnapshot,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
    ) -> CandidateRetrievalResult:
        started = monotonic_ns()
        result = super().retrieve(snapshot, authority=authority, current=current)
        self.retrieval = (result, monotonic_ns() - started)
        return result


def _pending(turn: NaturalTurn) -> PendingExposure:
    return PendingExposure(
        scope=turn.scope,
        operation_id=turn.operation_id,
        event_id=turn.stage_event_id,
        observed_at=turn.staged_at,
        input=turn.input,
    )


def _add_id(seen: set[UUID], identifier: UUID) -> None:
    if identifier in seen:
        raise ValueError("sequence identifiers must be unique")
    seen.add(identifier)


def _preflight(
    turns: Iterable[NaturalTurn], *, oracle_replay: bool
) -> tuple[tuple[tuple[NaturalTurn, PendingExposure], ...], set[UUID]]:
    prepared = []
    seen: set[UUID] = set()
    sources: dict[UUID, tuple[ScopeKey, InputData]] = {}
    previous_end = None
    for original in turns:
        turn = NaturalTurn.model_validate(original)
        pending = _pending(turn)
        source = turn.input
        prior = sources.get(source.input_id)
        if prior is None:
            _add_id(seen, source.input_id)
            _add_id(seen, source.context.request_id)
            if oracle_replay:
                sources[source.input_id] = (turn.scope, source)
            started = source.context.received_at or turn.staged_at
        else:
            if prior != (turn.scope, source):
                raise ValueError("reused oracle input must match the exact source and scope")
            # The source receipt time stays fixed. The new attempt has its own staging time.
            started = turn.staged_at
        if previous_end is not None and started < previous_end:
            raise ValueError("turns must be in nonoverlapping observation order")
        _add_id(seen, turn.operation_id)
        _add_id(seen, turn.stage_event_id)
        previous_end = turn.staged_at
        if turn.observed is not None:
            _add_id(seen, turn.observed.event_id)
            previous_end = turn.observed.observed_at
        prepared.append((turn, pending))
    return tuple(prepared), seen


def _record_observation(
    store: InMemoryEvidenceStore,
    pending: PendingExposure,
    history: EvidenceSnapshot,
    staged: ExposureReceipt,
    observed: ObservedTransport | None,
) -> ExposureReceipt:
    token = history.token
    if token is None or not store.snapshot_is_current(token, pending=pending):
        raise EvidenceStoreError("assessed attempt is no longer staged on the read snapshot")
    if observed is None:
        return staged
    state = _OBSERVED_STATES[observed.outcome]
    confirmed_here = (
        state is ExposureState.SENT_CONFIRMED and observed.actual_scope == pending.scope
    )
    event = ExposureEvent(
        scope=pending.scope,
        operation_id=pending.operation_id,
        event_id=observed.event_id,
        observed_at=observed.observed_at,
        state=state,
        actual_scope=observed.actual_scope,
        actual_input=pending.input if confirmed_here else None,
        actual_analysis=pending.analysis if confirmed_here else None,
    )
    reservation = (
        store.reserve(pending.scope, pending.operation_id, token)
        if state is not ExposureState.BLOCKED
        else None
    )
    return store.record(event, reservation)


def _require_exact_whole(whole: ExtentBinding, pending: PendingExposure) -> ExtentBinding:
    whole = ExtentBinding.model_validate(whole)
    occurrence = ExposureOccurrence(
        kind=OccurrenceKind.CURRENT,
        scope=pending.scope,
        operation_id=pending.operation_id,
        event_id=pending.event_id,
        input_id=pending.input.input_id,
        analysis_id=pending.analysis.metadata.analysis_id if pending.analysis is not None else None,
    )
    if (
        whole.occurrence != occurrence
        or whole.extent.kind is not ExtentKind.WHOLE
        or whole.extent.content_digest != text_digest(pending.input.text)
    ):
        raise ValueError("flow evidence must name the whole input of the exact staged attempt")
    return whole


def _unbound_whole(current: ExposureOccurrence, pending: PendingExposure) -> ExtentBinding:
    # Flow requires the structural input even when it cannot consume the diagnostic assessment.
    digest = text_digest(pending.input.text)
    return ExtentBinding(
        occurrence=current,
        extent=InformationExtent(
            asset=AssetReference(
                asset=VersionReference(identifier=f"unbound-{pending.event_id}", version=1),
                content_digest=digest,
            ),
            kind=ExtentKind.WHOLE,
            content_digest=digest,
        ),
    )


async def run_sequence(
    turns: Iterable[NaturalTurn],
    *,
    analyzer: InformationAnalyzer | None = None,
    oracle: StructuredOracle | None = None,
    semantic_client: LLMClient | None = None,
    semantic_limits: SemanticLimits | None = None,
    context_provider: ContextProvider | None = None,
    claim_validity_provider: ClaimValidityProvider | None = None,
    risk: RiskSetup | None = None,
    on_stage: StageObserver | None = None,
    compare_semantic_candidates: bool = False,
) -> SequenceResult:
    """Run a known-empty simulation using caller-supplied analysis and authority."""
    started = monotonic_ns()
    if (analyzer is None) == (oracle is None):
        raise ValueError("provide exactly one natural analyzer or structured oracle")
    if semantic_client is None and (semantic_limits is not None or risk is not None):
        raise ValueError("hybrid limits and risk assessment require a semantic client")
    if compare_semantic_candidates and risk is None:
        raise ValueError("semantic candidate comparison requires risk and flow checks")

    prepared, seen = _preflight(turns, oracle_replay=oracle is not None)
    oracle_analyses: dict[UUID, AnalysisResult] = {}
    store = InMemoryEvidenceStore(initial_history_known_empty=True)
    graph = _MeasuredGraphRetriever(store)
    rules_engine = RuleInferenceEngine(graph) if semantic_client is None else None
    hybrid_engine = (
        HybridInferenceEngine(graph, semantic_client, limits=semantic_limits)
        if semantic_client is not None
        else None
    )
    ledger = risk.ledger_factory(store) if risk is not None else None
    results = []
    for index, (turn, candidate) in enumerate(prepared, start=1):
        turn_started = monotonic_ns()
        trace = None
        if analyzer is not None:
            if on_stage is not None:
                on_stage(index, "extraction")
            analysis, trace = await analyzer.analyze_with_trace(candidate.input)
        else:
            assert oracle is not None
            analysis = oracle(candidate.input)
        analysis = AnalysisResult.model_validate(analysis)
        pending = PendingExposure.model_validate(
            candidate.model_copy(update={"analysis": analysis})
        )
        prior_analysis = oracle_analyses.get(candidate.input.input_id)
        if prior_analysis is None:
            _add_id(seen, analysis.metadata.analysis_id)
            if oracle is not None:
                oracle_analyses[candidate.input.input_id] = analysis
        elif analysis.model_dump_json() != prior_analysis.model_dump_json():
            raise ValueError("reused oracle input must match the exact analysis revision")
        after_analysis = monotonic_ns()
        staged = store.stage(pending)
        after_stage = monotonic_ns()
        history = store.snapshot(pending.scope)
        after_history = monotonic_ns()
        context = context_provider(pending, history) if context_provider is not None else (None, ())
        authority, validity = context
        after_context = graph_started = monotonic_ns()
        claim_validity_ns = annotation_count = None
        validity_gaps = ()
        if claim_validity_provider is not None:
            if validity:
                raise ValueError("claim validity requires a single provider")
            prepared_validity = claim_validity_provider(
                store=store, pending=pending, history=history
            )
            validity = prepared_validity.annotations
            context = authority, validity
            annotation_count = len(validity)
            validity_gaps = prepared_validity.gaps
            graph_started = monotonic_ns()
            claim_validity_ns = graph_started - after_context
        snapshot = graph.build(pending.scope, authority=authority, current=pending)
        after_graph = monotonic_ns()
        if snapshot.token != history.token:
            raise EvidenceStoreError("assessment graph and history query use different snapshots")
        graph.retrieval = None
        if hybrid_engine is not None and on_stage is not None:
            on_stage(index, "semantic")
        inference_started = monotonic_ns()
        hybrid = None
        if hybrid_engine is not None:
            hybrid = await hybrid_engine.infer(
                snapshot, authority=authority, current=pending, validity=validity
            )
            rules = hybrid.rules
        else:
            assert rules_engine is not None
            rules = rules_engine.infer(
                snapshot, authority=authority, current=pending, validity=validity
            )
        after_inference = monotonic_ns()
        diagnostic_query_ns = hybrid_query_ns = None
        if graph.retrieval is None:
            graph.retrieve(snapshot, authority=authority, current=pending)
            assert graph.retrieval is not None
            candidates, diagnostic_query_ns = graph.retrieval
            decision_finished = monotonic_ns()
        else:
            candidates, hybrid_query_ns = graph.retrieval
            decision_finished = after_inference

        assessment = flow = None
        evidence_ns = risk_ns = flow_ns = None
        if risk is not None:
            assert hybrid is not None and hybrid_engine is not None and ledger is not None
            evidence_started = decision_finished
            # Use the same authority and validity observations during issue and consumption.
            risk_engine = RiskEngine(
                hybrid_engine, ledger, context_provider=lambda _, prepared=context: prepared
            )
            flow_engine = SyntheticFlowControl(risk_engine, ledger)
            policy_failure = None
            try:
                whole = risk.prepare_evidence(ledger, risk_engine, hybrid, pending)
            except PolicyUnavailableError as exc:
                policy_failure = exc
                if exc.binding.history != history.token or exc.binding.business != risk.business:
                    raise
                whole = _unbound_whole(exc.binding.current, pending)
            whole = _require_exact_whole(whole, pending)
            after_evidence = monotonic_ns()
            try:
                assessment = risk_engine.assess(hybrid, business=risk.business, current=pending)
            except EvidenceVerificationError:
                if policy_failure is not None:
                    raise
                # E.g. an unavailable trusted route prevents issuance. Flow consumes absence.
                pass
            after_risk = monotonic_ns()
            if policy_failure is not None and (
                assessment is None
                or assessment.binding != policy_failure.binding
                or assessment.policy is not None
                or not any(
                    gap.required and gap.check is MandatoryCheck.POLICY for gap in assessment.gaps
                )
            ):
                raise policy_failure
            flow = flow_engine.check(assessment, current=pending, whole=whole)
            decision_finished = monotonic_ns()
            evidence_ns = after_evidence - evidence_started
            risk_ns = after_risk - after_evidence
            flow_ns = decision_finished - after_risk

        comparison = comparison_ns = comparison_error = None
        outcome_started = decision_finished
        if compare_semantic_candidates:
            comparison_started = monotonic_ns()
            try:
                if __package__:
                    from .phase69_semantic_candidates import compare_candidates
                else:
                    from phase69_semantic_candidates import compare_candidates

                comparison = compare_candidates(
                    graph,
                    snapshot,
                    authority=authority,
                    current=pending,
                    validity=validity,
                    limits=semantic_limits,
                )
            except Exception:
                comparison_error = "comparison_failed"
            outcome_started = monotonic_ns()
            comparison_ns = outcome_started - comparison_started
        receipt = _record_observation(store, pending, history, staged, turn.observed)
        outcome_ns = monotonic_ns() - outcome_started if receipt is not staged else None
        results.append(
            TurnResult(
                pending=pending,
                extraction_trace=trace,
                history_before=history,
                candidates=candidates,
                rules=rules,
                hybrid=hybrid,
                assessment=assessment,
                flow=flow,
                observed=turn.observed,
                receipt=receipt,
                candidate_comparison=comparison,
                candidate_comparison_error=comparison_error,
                claim_validity_annotation_count=annotation_count,
                claim_validity_gaps=validity_gaps,
                latencies=StageLatencies(
                    analysis_ns=after_analysis - turn_started,
                    stage_ns=after_stage - after_analysis,
                    history_query_ns=after_history - after_stage,
                    authority_ns=after_context - after_history
                    if context_provider is not None
                    else None,
                    graph_build_ns=after_graph - graph_started,
                    diagnostic_candidate_query_ns=diagnostic_query_ns,
                    hybrid_candidate_query_ns=hybrid_query_ns,
                    inference_ns=after_inference - inference_started,
                    evidence_preparation_ns=evidence_ns,
                    risk_ns=risk_ns,
                    flow_ns=flow_ns,
                    before_outcome_ns=decision_finished - turn_started,
                    outcome_write_ns=outcome_ns,
                    comparison_ns=comparison_ns,
                    claim_validity_preparation_ns=claim_validity_ns,
                ),
            )
        )
    return SequenceResult(tuple(results), store, monotonic_ns() - started)
