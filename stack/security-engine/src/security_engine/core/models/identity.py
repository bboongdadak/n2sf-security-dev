from enum import StrEnum
from typing import Annotated, Self
from uuid import UUID

from pydantic import Field, model_validator

from .base import BaseSchema, NonBlankStr
from .context import InputData, SourceSpan
from .evidence import CoverageIssue, CoverageStatus, ExposureReceipt, ScopeKey, SnapshotToken
from .information import Entity, EntityMention

_IdentifierText = Annotated[NonBlankStr, Field(max_length=256)]


class EntityEvidenceKind(StrEnum):
    CONFIRMED = "confirmed"
    PENDING = "pending"


class CrossInputEntityReference(BaseSchema):
    scope: ScopeKey = Field(repr=False)
    operation_id: UUID
    input_id: UUID
    analysis_id: UUID
    entity_id: UUID
    kind: EntityEvidenceKind = EntityEvidenceKind.CONFIRMED

    @property
    def local_key(self) -> tuple[ScopeKey, EntityEvidenceKind, UUID, UUID, UUID]:
        return self.scope, self.kind, self.input_id, self.analysis_id, self.entity_id


class MentionEvidenceReference(BaseSchema):
    entity: CrossInputEntityReference
    mention_id: UUID
    source_span: SourceSpan

    @model_validator(mode="after")
    def _check_source(self) -> Self:
        if self.source_span.input_id != self.entity.input_id:
            raise ValueError("mention evidence must refer to the same input")
        return self


class IdentityStatementReference(BaseSchema):
    entity: CrossInputEntityReference
    statement_id: UUID


class ResolvedEntityEvidence(BaseSchema):
    reference: CrossInputEntityReference
    receipt: ExposureReceipt
    input: InputData = Field(repr=False)
    entity: Entity = Field(repr=False)
    mentions: tuple[EntityMention, ...] = Field(repr=False)


class IdentifierNamespace(BaseSchema):
    """A trusted issuer namespace with stable, unique, single-valued identifiers."""

    issuer: _IdentifierText = Field(repr=False)
    namespace: _IdentifierText = Field(repr=False)


class IdentifierAssertionReference(BaseSchema):
    assertion_id: UUID
    entity: CrossInputEntityReference


class VerifiedIdentifier(IdentifierAssertionReference):
    """Independently attested ownership of an opaque identifier by an exact entity."""

    issuer: _IdentifierText = Field(repr=False)
    namespace: _IdentifierText = Field(repr=False)
    value: _IdentifierText = Field(repr=False)


class IdentityAuthoritySnapshot(BaseSchema):
    """Complete, current authority data for one scope, supplied by a trusted caller."""

    scope: ScopeKey = Field(repr=False)
    revision: UUID
    namespaces: tuple[IdentifierNamespace, ...] = Field(default=(), repr=False)
    assertions: tuple[VerifiedIdentifier, ...] = Field(default=(), repr=False)

    @model_validator(mode="after")
    def _check_scope_and_namespaces(self) -> Self:
        namespaces = {(item.issuer, item.namespace) for item in self.namespaces}
        if len(namespaces) != len(self.namespaces):
            raise ValueError("identifier namespaces must be unique")
        if len({item.assertion_id for item in self.assertions}) != len(self.assertions):
            raise ValueError("identifier assertion IDs must be unique")
        if any(item.entity.scope != self.scope for item in self.assertions):
            raise ValueError("identifier assertions must belong to the authority scope")
        if any((item.issuer, item.namespace) not in namespaces for item in self.assertions):
            raise ValueError("identifier assertions require an approved issuer namespace")
        return self


class IdentityLinkStatus(StrEnum):
    MATCH = "match"
    NO_MATCH = "no_match"
    UNRESOLVED = "unresolved"


class IdentityReason(StrEnum):
    SHARED_NAME = "shared_name"
    UNVERIFIED_IDENTIFIER = "unverified_identifier"
    VERIFIED_IDENTIFIER = "verified_identifier"
    SHARED_CONTEXT = "shared_context"
    IDENTIFIER_COLLISION = "identifier_collision"
    TYPE_MISMATCH = "type_mismatch"
    OPPOSED_CONTEXT = "opposed_context"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    INCOMPLETE_ENDPOINT = "incomplete_endpoint"
    AMBIGUOUS_CANDIDATES = "ambiguous_candidates"
    PAIRWISE_SUPPORT_MISSING = "pairwise_support_missing"


class IdentitySupport(BaseSchema):
    reason: IdentityReason
    mentions: tuple[MentionEvidenceReference, ...] = ()
    statements: tuple[IdentityStatementReference, ...] = ()
    assertions: tuple[IdentifierAssertionReference, ...] = ()


class IdentityLink(BaseSchema):
    left: CrossInputEntityReference
    right: CrossInputEntityReference
    status: IdentityLinkStatus
    support: tuple[IdentitySupport, ...]

    @property
    def reasons(self) -> tuple[IdentityReason, ...]:
        return tuple(item.reason for item in self.support)

    @model_validator(mode="after")
    def _check_endpoints(self) -> Self:
        if self.left.scope != self.right.scope or (
            self.left.input_id == self.right.input_id
            or self.left.analysis_id == self.right.analysis_id
        ):
            raise ValueError("identity links require distinct inputs and analyses in one scope")
        if not self.support or len(set(self.reasons)) != len(self.support):
            raise ValueError("an identity link requires unique decision reasons")
        endpoints = {self.left.local_key, self.right.local_key}
        verified = set()
        for item in self.support:
            if any(
                ref.entity.local_key not in endpoints
                for refs in (item.mentions, item.statements, item.assertions)
                for ref in refs
            ):
                raise ValueError("identity evidence must refer to a link endpoint")
            if item.reason is IdentityReason.VERIFIED_IDENTIFIER:
                verified.update(ref.entity.local_key for ref in item.assertions)
        if self.status is IdentityLinkStatus.MATCH and verified != endpoints:
            raise ValueError("identity matches require both independently attested endpoints")
        return self


class CanonicalEntity(BaseSchema):
    canonical_id: UUID
    entity_type: NonBlankStr = Field(repr=False)
    members: Annotated[tuple[CrossInputEntityReference, ...], Field(min_length=1)]
    mentions: tuple[MentionEvidenceReference, ...] = ()
    normalized_names: tuple[NonBlankStr, ...] = Field(default=(), repr=False)

    @model_validator(mode="after")
    def _check_members(self) -> Self:
        members = set(self.members)
        if len(members) != len(self.members) or len({ref.scope for ref in self.members}) != 1:
            raise ValueError("canonical members must be unique within one scope")
        if any(mention.entity not in members for mention in self.mentions):
            raise ValueError("canonical mention evidence must refer to a member")
        return self


class IdentityIssue(StrEnum):
    UNRESOLVED_CANDIDATES = "unresolved_candidates"
    IDENTITY_CONFLICT = "identity_conflict"
    CANDIDATE_LIMIT = "candidate_limit"
    ANALYSIS_LIMIT = "analysis_limit"
    EVIDENCE_LIMIT = "evidence_limit"
    NAME_LIMIT = "name_limit"
    AUTHORITY_REFERENCE_UNAVAILABLE = "authority_reference_unavailable"
    PENDING_UNAVAILABLE = "pending_unavailable"
    AMBIGUOUS_SOURCE = "ambiguous_source"


class EntityResolutionView(BaseSchema):
    canonical_entities: tuple[CanonicalEntity, ...] = Field(default=(), repr=False)
    links: tuple[IdentityLink, ...] = Field(default=(), repr=False)
    coverage: CoverageStatus
    coverage_issues: tuple[CoverageIssue, ...] = ()
    identity_issues: tuple[IdentityIssue, ...] = ()


class EntityResolutionResult(BaseSchema):
    scope: ScopeKey | None = Field(repr=False)
    token: SnapshotToken | None
    authority_revision: UUID | None
    authority_binding: NonBlankStr | None = Field(repr=False)
    pending_binding: NonBlankStr | None = Field(repr=False)
    history: EntityResolutionView
    preview: EntityResolutionView | None = None


class IdentityInvalidationReason(StrEnum):
    HISTORY_SNAPSHOT_CHANGED = "history_snapshot_changed"
    AUTHORITY_CHANGED = "authority_changed"
    PENDING_CHANGED = "pending_changed"
    SUPPORT_NO_LONGER_CONFIRMED = "support_no_longer_confirmed"


class IdentityRevalidation(BaseSchema):
    result: EntityResolutionResult
    invalidated_by: tuple[IdentityInvalidationReason, ...]
    withdrawn_history: tuple[IdentityLink, ...] = Field(default=(), repr=False)
    withdrawn_preview: tuple[IdentityLink, ...] = Field(default=(), repr=False)
