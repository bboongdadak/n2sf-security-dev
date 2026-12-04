"""Run one registered Phase 6.9 session using an explicitly supplied transport."""

from dataclasses import dataclass, field
from functools import partial

import httpx

from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import OllamaSettings
from security_engine.engines.aggregation import SemanticLimits

from .phase69_claim_validity import build_claim_validity
from .phase69_natural_authority import AuthorityInputError, load_natural_authority
from .phase69_natural_corpus import PilotSession
from .phase69_natural_driver import RiskSetup, SequenceResult, run_sequence
from .phase69_natural_replay import build_natural_turns
from .phase69_ollama_observer import OllamaObservation, OllamaObserver
from .phase69_registry_authority import registry_authority

MAX_EXTRACTION_CALLS = 2


@dataclass(frozen=True, slots=True)
class ObservedSession:
    result: SequenceResult = field(repr=False)
    model: str
    repeat: int
    case_id: str
    observations: tuple[OllamaObservation, ...]
    generate_attempts: int
    chat_post_attempts: int
    dropped_observations: int


async def run_natural_session(
    session: PilotSession,
    *,
    transport: httpx.AsyncBaseTransport,
    risk: RiskSetup,
    semantic_limits: SemanticLimits | None = None,
    compare_semantic_candidates: bool = False,
    bind_claim_validity: bool = False,
) -> ObservedSession:
    """Run observed flow checks with optional sealed validity and offline comparison."""
    if not isinstance(transport, httpx.AsyncBaseTransport):
        raise TypeError("an explicit Ollama transport is required")
    if not isinstance(risk, RiskSetup):
        raise TypeError("an explicit RiskSetup is required")
    settings = OllamaSettings(model=session.model)
    turns = build_natural_turns(session)
    claim_validity_provider = None
    if bind_claim_validity:
        try:
            authority = load_natural_authority(session, turns=turns)
        except AuthorityInputError as exc:
            if exc.code != "authority_case_mismatch":
                raise
            authority = None
        claim_validity_provider = partial(build_claim_validity, authority)
    async with OllamaObserver(
        settings, case_ref=session.case_number, transport=transport
    ) as observer:
        result = await run_sequence(
            turns,
            analyzer=InformationAnalyzer(observer, max_llm_calls=MAX_EXTRACTION_CALLS),
            semantic_client=observer,
            semantic_limits=semantic_limits,
            context_provider=lambda pending, history: (
                registry_authority(session.case, pending, history),
                (),
            ),
            claim_validity_provider=claim_validity_provider,
            risk=risk,
            on_stage=lambda turn_ref, stage: observer.set_scope(turn_ref=turn_ref, stage=stage),
            compare_semantic_candidates=compare_semantic_candidates,
        )
        return ObservedSession(
            result=result,
            model=session.model,
            repeat=session.repeat,
            case_id=session.case.case_id,
            observations=observer.records,
            generate_attempts=observer.generate_attempts,
            chat_post_attempts=observer.chat_post_attempts,
            dropped_observations=observer.dropped_records,
        )
