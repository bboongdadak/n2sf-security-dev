"""Immutable Phase 6.5 graph projections and candidate provenance."""

from enum import StrEnum
from typing import Annotated, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, model_validator

from security_engine.core.models import (
    AnalysisIssueCode,
    AnalysisStatus,
    BaseSchema,
    CoverageIssue,
    CoverageStatus,
    CrossInputEntityReference,
    Entity,
    EntityEvidenceKind,
    EntityMention,
    EvidenceReference,
    IdentityInvalidationReason,
    IdentityIssue,
    IdentityLink,
    IdentityLinkStatus,
    ScopeKey,
    SnapshotToken,
    Statement,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
)


class GraphLimits(BaseSchema):
    max_depth: Annotated[int, Field(ge=0, le=2)] = 2
    max_candidates: Annotated[int, Field(gt=0)] = 100
    max_work_items: Annotated[int, Field(gt=0)] = 20_000
    max_projection_items: Annotated[int, Field(gt=0)] = 40_000
    max_text_codepoints: Annotated[int, Field(gt=0)] = 16 * 1024 * 1024


class GraphIssue(StrEnum):
    PROJECTION_LIMIT = "projection_limit"
    DEPTH_LIMIT = "depth_limit"
    CANDIDATE_LIMIT = "candidate_limit"
    WORK_LIMIT = "work_limit"
    PENDING_UNAVAILABLE = "pending_unavailable"
    STALE_SNAPSHOT = "stale_snapshot"


class CandidateKind(StrEnum):
    CLAIM_PATH = "claim_path"
    VALUE_JOIN = "value_join"
    REATTRIBUTION = "reattribution"


class CandidateMode(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"


class GraphSource(BaseSchema):
    scope: ScopeKey = Field(repr=False)
    operation_id: UUID
    event_id: UUID
    input_id: UUID
    analysis_id: UUID | None
    kind: EntityEvidenceKind
    observed_at: AwareDatetime = Field(repr=False)
    sequence: int | None
    analysis_status: AnalysisStatus | None
    analysis_issues: tuple[AnalysisIssueCode, ...] = ()


class GraphEntity(BaseSchema):
    reference: CrossInputEntityReference
    canonical_id: UUID
    entity: Entity = Field(repr=False)
    mentions: tuple[EntityMention, ...] = Field(repr=False)


class GraphClaim(BaseSchema):
    source: GraphSource = Field(repr=False)
    statement: Statement = Field(repr=False)
    subject: CrossInputEntityReference
    object_entity: CrossInputEntityReference | None
    subject_canonical_id: UUID
    object_canonical_id: UUID | None
    novel_current: bool = False

    @property
    def eligible(self) -> bool:
        return (
            self.statement.origin is StatementOrigin.EXTRACTED
            and self.statement.polarity is StatementPolarity.POSITIVE
            and self.statement.certainty is StatementCertainty.CERTAIN
            and not self.statement.is_hypothetical
        )

    @property
    def evidence_reference(self) -> EvidenceReference | None:
        """Look up direct historical evidence in the store with the graph token."""
        if (
            self.source.kind is not EntityEvidenceKind.CONFIRMED
            or self.source.analysis_id is None
            or self.statement.origin is not StatementOrigin.EXTRACTED
        ):
            return None
        return EvidenceReference(
            scope=self.source.scope,
            operation_id=self.source.operation_id,
            input_id=self.source.input_id,
            analysis_id=self.source.analysis_id,
            statement_id=self.statement.statement_id,
        )


class GraphView(BaseSchema):
    sources: tuple[GraphSource, ...] = Field(default=(), repr=False)
    entities: tuple[GraphEntity, ...] = Field(default=(), repr=False)
    claims: tuple[GraphClaim, ...] = Field(default=(), repr=False)
    links: tuple[IdentityLink, ...] = Field(default=(), repr=False)
    coverage: CoverageStatus
    coverage_issues: tuple[CoverageIssue, ...] = ()
    identity_issues: tuple[IdentityIssue, ...] = ()


class KnowledgeGraphSnapshot(BaseSchema):
    scope: ScopeKey | None = Field(repr=False)
    token: SnapshotToken | None
    authority_revision: UUID | None = None
    history: GraphView = Field(repr=False)
    current: GraphView | None = Field(default=None, repr=False)
    combined: GraphView | None = Field(default=None, repr=False)
    issues: tuple[GraphIssue, ...] = ()


class CombinationCandidate(BaseSchema):
    kind: CandidateKind
    mode: CandidateMode
    claims: tuple[GraphClaim, ...] = Field(repr=False)
    reversed_claims: tuple[bool, ...]
    identity_links: tuple[IdentityLink, ...] = Field(default=(), repr=False)
    current_entity: CrossInputEntityReference | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _validate_path_shape(self) -> Self:
        length = len(self.claims)
        if length != len(self.reversed_claims) or not all(claim.eligible for claim in self.claims):
            raise ValueError("candidate requires an orientation for each eligible claim")
        if any(link.status is IdentityLinkStatus.NO_MATCH for link in self.identity_links):
            raise ValueError("candidate cannot use an excluded identity link")
        unresolved = sum(
            link.status is IdentityLinkStatus.UNRESOLVED for link in self.identity_links
        )
        if unresolved != (self.mode is CandidateMode.POTENTIAL):
            raise ValueError("only a potential path may use one unresolved link")
        if self.kind is CandidateKind.CLAIM_PATH:
            if length not in (2, 3) or self.current_entity is not None:
                raise ValueError("claim path requires two or three oriented claims")
        elif self.kind is CandidateKind.VALUE_JOIN:
            if length != 2 or self.identity_links or self.current_entity is not None:
                raise ValueError("value join requires two claims and their explicit values")
        elif length != 1 or len(self.identity_links) != 1 or self.current_entity is None:
            raise ValueError("reattribution requires one claim and one current identity link")
        return self


class CandidateRetrievalResult(BaseSchema):
    snapshot: KnowledgeGraphSnapshot = Field(repr=False)
    confirmed: tuple[CombinationCandidate, ...] = Field(default=(), repr=False)
    potential: tuple[CombinationCandidate, ...] = Field(default=(), repr=False)
    coverage: CoverageStatus
    coverage_issues: tuple[CoverageIssue, ...] = ()
    identity_issues: tuple[IdentityIssue, ...] = ()
    issues: tuple[GraphIssue, ...] = ()
    work_items: Annotated[int, Field(ge=0)] = 0


class GraphRevalidation(BaseSchema):
    snapshot: KnowledgeGraphSnapshot = Field(repr=False)
    invalidated_by: tuple[IdentityInvalidationReason, ...]
    withdrawn_history: tuple[IdentityLink, ...] = Field(default=(), repr=False)
    withdrawn_preview: tuple[IdentityLink, ...] = Field(default=(), repr=False)
