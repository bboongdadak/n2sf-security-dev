"""Opt-in raw diagnostics and fixed operational codes for a single analysis."""

from dataclasses import dataclass, field
from uuid import UUID

from security_engine.core.llm import LLMMetadata
from security_engine.core.models import SourceSpan

from .raw import InvalidCandidate, RawExtraction
from .vocabulary import EntityType


@dataclass(frozen=True)
class RuleCandidate:
    kind: EntityType
    source_span: SourceSpan
    normalized_value: str | int = field(repr=False)


@dataclass(frozen=True)
class NormalizationTrace:
    source_span: SourceSpan
    normalized_value: str | int = field(repr=False)


@dataclass(frozen=True)
class ChunkTrace:
    start: int
    end: int
    elapsed_seconds: float = 0.0
    metadata: LLMMetadata | None = None
    raw: RawExtraction | None = field(default=None, repr=False)
    error: str | None = None
    invalid_candidates: tuple[InvalidCandidate, ...] = ()


@dataclass(frozen=True)
class Rejection:
    stage: str
    reason: str
    chunk_start: int | None = None
    source_span: SourceSpan | None = None
    category: str | None = None


@dataclass(frozen=True)
class Finding:
    reason: str
    source_span: SourceSpan
    disposition: str
    kind: str


@dataclass(frozen=True)
class StageTrace:
    stage: str
    status: str


@dataclass(frozen=True)
class MentionTrace:
    mention_id: UUID
    sources: tuple[str, ...]


@dataclass(frozen=True)
class AnalysisTrace:
    chunks: tuple[ChunkTrace, ...]
    rule_candidates: tuple[RuleCandidate, ...]
    normalizations: tuple[NormalizationTrace, ...]
    rejections: tuple[Rejection, ...]
    stages: tuple[StageTrace, ...]
    elapsed_seconds: float
    llm_calls: int
    mentions: tuple[MentionTrace, ...] = ()
    findings: tuple[Finding, ...] = ()
