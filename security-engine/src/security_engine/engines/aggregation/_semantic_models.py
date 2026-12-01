"""Bounded structured LLM output and separate hybrid inference provenance."""

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import Field

from security_engine.core.models import BaseSchema, CoverageStatus, IdentityLink, SourceSpan
from security_engine.core.models.base import NonBlankStr

from ._graph_models import GraphClaim, GraphIssue
from ._inference_models import ClaimValidity, InferenceArgument, InferenceNovelty, InferenceResult

_PositiveInt = Annotated[int, Field(gt=0)]
_CandidateID = Annotated[str, Field(pattern=r"^c[1-9][0-9]{0,2}$")]
_AtomID = Annotated[str, Field(pattern=r"^[ev][1-9][0-9]{0,2}$")]
_ClaimID = Annotated[str, Field(pattern=r"^s[1-9][0-9]{0,2}$")]
_REIDENTIFICATION_ROLES = {"responsible_for", "member_of", "uses", "operates"}
_BUSINESS_ATTRIBUTES = {
    "responsible_for": {"budget", "scheduled_for", "evaluation"},
    "operates": {"budget", "evaluation", "ip_address", "scheduled_for"},
    "uses": {"ip_address"},
}


class SemanticProposal(BaseSchema):
    kind: Literal["conclusion", "counterevidence"]
    predicate: Annotated[NonBlankStr, Field(max_length=64)]
    arguments: Annotated[tuple[_AtomID, ...], Field(min_length=2, max_length=3, repr=False)]
    evidence: Annotated[tuple[_ClaimID, ...], Field(min_length=1, max_length=8, repr=False)]
    candidate: _CandidateID


class SemanticResponse(BaseSchema):
    proposals: Annotated[tuple[SemanticProposal, ...], Field(max_length=12, repr=False)]


class SemanticLimits(BaseSchema):
    max_calls: Annotated[int, Field(ge=0, le=1)] = 1
    max_input_tokens: Annotated[int, Field(gt=0, le=3584)] = 3584
    max_output_tokens: Annotated[int, Field(gt=0, le=512)] = 512
    max_candidates: Annotated[int, Field(gt=0, le=16)] = 4
    max_claims_per_candidate: Annotated[int, Field(ge=2, le=8)] = 6
    max_quote_bytes: Annotated[int, Field(gt=0, le=1024)] = 256
    max_work_items: _PositiveInt = 20_000
    timeout_seconds: Annotated[float, Field(gt=0, le=120)] = 120.0


class SemanticIssue(StrEnum):
    GRAPH_UNAVAILABLE = "graph_unavailable"
    STALE_SNAPSHOT = "stale_snapshot"
    GRAPH_SEARCH_LIMIT = "graph_search_limit"
    CANDIDATE_LIMIT = "candidate_limit"
    CONTEXT_LIMIT = "context_limit"
    EVIDENCE_UNAVAILABLE = "evidence_unavailable"
    WORK_LIMIT = "work_limit"
    CALL_LIMIT = "call_limit"
    TOKEN_LIMIT = "token_limit"
    USAGE_UNAVAILABLE = "usage_unavailable"
    UNSUPPORTED_CANDIDATE = "unsupported_candidate"
    REPEATED_INPUT = "repeated_input"
    DEADLINE = "deadline"
    MODEL_UNAVAILABLE = "model_unavailable"
    GENERATION_INTERRUPTED = "generation_interrupted"
    INVALID_RESPONSE = "invalid_response"
    PROPOSAL_REJECTED = "proposal_rejected"
    NOVELTY_UNVERIFIED = "novelty_unverified"
    VALIDITY_UNAVAILABLE = "validity_unavailable"


class SemanticRejectionReason(StrEnum):
    UNKNOWN_REFERENCE = "unknown_reference"
    DUPLICATE_REFERENCE = "duplicate_reference"
    OUTSIDE_CANDIDATE = "outside_candidate"
    UNSUPPORTED_PREDICATE = "unsupported_predicate"
    UNSUPPORTED_ARGUMENTS = "unsupported_arguments"
    UNGROUNDED_ARGUMENT = "ungrounded_argument"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    NOT_CROSS_VIEW = "not_cross_view"
    RULE_NOT_REPRODUCED = "rule_not_reproduced"
    RULE_EVIDENCE_MISMATCH = "rule_evidence_mismatch"
    RULE_REJECTED = "rule_rejected"
    NO_MATCH = "no_match"
    VALIDITY_CONFLICT = "validity_conflict"


class SemanticMode(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    REJECTED = "rejected"


class SemanticRejection(BaseSchema):
    proposal_index: Annotated[int, Field(ge=0)]
    reason: SemanticRejectionReason


class SemanticEvidence(BaseSchema):
    claim: GraphClaim = Field(repr=False)
    citations: tuple[SourceSpan, ...] = Field(repr=False)


class SemanticAlternative(BaseSchema):
    evidence: tuple[SemanticEvidence, ...] = Field(repr=False)
    related_evidence: tuple[SemanticEvidence, ...] = Field(repr=False)
    identity_links: tuple[IdentityLink, ...] = Field(repr=False)
    counterpoint_alignments: tuple[tuple[IdentityLink, ...], ...] = Field(repr=False)
    validity: tuple[ClaimValidity, ...] = Field(repr=False)
    rule_roots: tuple[int, ...]
    proposal_predicate: NonBlankStr | None


class SemanticFinding(BaseSchema):
    predicate: NonBlankStr
    proposal_predicate: NonBlankStr | None = None
    arguments: tuple[InferenceArgument, ...] = Field(repr=False)
    evidence: tuple[SemanticEvidence, ...] = Field(repr=False)
    novelty: InferenceNovelty
    mode: SemanticMode
    source_views: tuple[Literal["H", "C"], ...]
    identity_links: tuple[IdentityLink, ...] = Field(default=(), repr=False)
    validity: tuple[ClaimValidity, ...] = Field(default=(), repr=False)
    related_evidence: tuple[SemanticEvidence, ...] = Field(default=(), repr=False)
    counterpoint_alignments: tuple[tuple[IdentityLink, ...], ...] = Field(default=(), repr=False)
    rule_group: Literal["confirmed", "potential", "rejected"] | None = None
    rule_index: int | None = None
    rule_roots: tuple[int, ...] = ()
    alternatives: tuple[SemanticAlternative, ...] = Field(default=(), repr=False)


class SemanticMetrics(BaseSchema):
    calls: Annotated[int, Field(ge=0, le=1)] = 0
    estimated_input_tokens: int | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    model: NonBlankStr | None = None
    elapsed_seconds: Annotated[float, Field(ge=0)]
    selection_seconds: Annotated[float, Field(ge=0)] = 0
    llm_elapsed_seconds: float | None = None


class HybridInferenceResult(BaseSchema):
    rules: InferenceResult = Field(repr=False)
    hypotheses: tuple[SemanticFinding, ...] = Field(default=(), repr=False)
    matches: tuple[SemanticFinding, ...] = Field(default=(), repr=False)
    counterevidence: tuple[SemanticFinding, ...] = Field(default=(), repr=False)
    rejected: tuple[SemanticRejection, ...] = ()
    coverage: CoverageStatus
    issues: tuple[SemanticIssue, ...] = ()
    graph_search_issues: tuple[GraphIssue, ...] = ()
    metrics: SemanticMetrics
