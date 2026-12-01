"""Project original evidence into independent scoped graph views."""

from collections.abc import Collection
from dataclasses import dataclass, field
from hashlib import sha256
from uuid import UUID, uuid5

from security_engine.core.models import (
    AnalysisResult,
    CoverageIssue,
    CoverageStatus,
    CrossInputEntityReference,
    EntityEvidenceKind,
    EntityReference,
    EntityResolutionView,
    EvidenceSnapshot,
    IdentityIssue,
    IdentityLink,
    IdentityLinkStatus,
    InputData,
    LiteralDatatype,
    LiteralValue,
    MentionEvidenceReference,
    PendingExposure,
    ScopeKey,
    SourceSpan,
)

from ._graph_models import GraphClaim, GraphEntity, GraphLimits, GraphSource, GraphView
from ._identity_candidates import _type_key, normalize_identity_name
from .entity_resolution import _CURRENT_ANALYSIS_ISSUES

_LOCAL_NAMESPACE = UUID("64f5b656-1fc0-4c0a-9a55-a1a9606cd42c")
type LocalEntityKey = tuple[ScopeKey, EntityEvidenceKind, UUID, UUID, UUID]
type ClaimKey = tuple[UUID, UUID]
type OriginalClaimSource = tuple[ScopeKey, UUID, UUID | None]
type OriginalClaimKey = tuple[OriginalClaimSource, UUID]
type ValueKey = tuple[str, LiteralDatatype, str | int | float | bool]
type CanonicalPair = frozenset[UUID]
type EntityNames = tuple[tuple[str, MentionEvidenceReference], ...]


def claim_key(claim: GraphClaim) -> ClaimKey:
    return claim.source.operation_id, claim.statement.statement_id


def original_claim_key(claim: GraphClaim) -> OriginalClaimKey:
    source = claim.source
    return (source.scope, source.input_id, source.analysis_id), claim.statement.statement_id


def value_key(claim: GraphClaim) -> ValueKey | None:
    value = claim.statement.object
    if isinstance(value, LiteralValue):
        return claim.statement.predicate, value.datatype, value.value
    return None


def distinct_endpoints(
    left: GraphClaim, right: GraphClaim, exclusions: Collection[CanonicalPair]
) -> bool:
    positions = (
        (left.subject, right.subject, left.subject_canonical_id, right.subject_canonical_id),
        (
            left.object_entity,
            right.object_entity,
            left.object_canonical_id,
            right.object_canonical_id,
        ),
    )
    for first, second, first_id, second_id in positions:
        if first is None or second is None or first_id is None or second_id is None:
            continue
        # Distinct entity positions in one analysis, or an explicit NO_MATCH
        # across analyses, keep homonymous citations from masking each other.
        if first_id != second_id and (
            first.local_key[:-1] == second.local_key[:-1]
            or frozenset((first_id, second_id)) in exclusions
        ):
            return True
    return False


def coverage_status(view: GraphView, *, extra_gap: bool = False) -> CoverageStatus:
    if view.coverage is CoverageStatus.COMPLETE and not extra_gap:
        return CoverageStatus.COMPLETE
    return CoverageStatus.PARTIAL if view.entities or view.claims else CoverageStatus.FAILED


class ProjectionLimitReached(Exception):
    pass


@dataclass
class _ProjectionBudget:
    items: int
    codepoints: int

    def charge(self, items: int = 0, codepoints: int = 0) -> None:
        self.items -= items
        self.codepoints -= codepoints
        if self.items < 0 or self.codepoints < 0:
            raise ProjectionLimitReached


@dataclass
class _SourceFacts:
    source: GraphSource = field(repr=False)
    root: bytes = field(repr=False)
    entities: list[GraphEntity] = field(default_factory=list, repr=False)
    claims: list[GraphClaim] = field(default_factory=list, repr=False)
    citations: dict[ClaimKey, bytes] = field(default_factory=dict, repr=False)
    names: dict[LocalEntityKey, EntityNames] = field(default_factory=dict, repr=False)


@dataclass
class Projection:
    history: GraphView
    current: GraphView | None
    combined: GraphView | None
    roots: dict[UUID, bytes] = field(repr=False)
    citations: dict[ClaimKey, bytes] = field(repr=False)
    exclusions: dict[CanonicalPair, IdentityLink] = field(repr=False)
    entity_bindings: dict[LocalEntityKey, bytes] = field(repr=False)
    repeated_current: bool
    names: dict[LocalEntityKey, EntityNames] = field(default_factory=dict, repr=False)
    history_exclusions: dict[CanonicalPair, IdentityLink] = field(default_factory=dict, repr=False)


def _materialize(
    source: GraphSource, data: InputData, analysis: AnalysisResult | None, budget: _ProjectionBudget
) -> _SourceFacts:
    budget.charge(1, len(data.text))
    facts = _SourceFacts(source, sha256(data.text.encode()).digest())
    if analysis is None:
        return facts

    budget.charge(len(analysis.entities) + len(analysis.mentions) + len(analysis.statements))
    mentions = {mention.mention_id: mention for mention in analysis.mentions}
    scope_key = source.scope.model_dump_json()
    by_id = {}
    endpoint_shapes = {}
    clips: dict[SourceSpan, bytes] = {}

    def excerpt(span: SourceSpan) -> bytes:
        if span not in clips:
            budget.charge(codepoints=span.end - span.start)
            clips[span] = sha256(data.text[span.start : span.end].encode()).digest()
        return clips[span]

    for entity in analysis.entities:
        budget.charge(len(entity.mention_ids) + len(entity.identifiers), len(entity.entity_type))
        ref = CrossInputEntityReference(
            scope=source.scope,
            operation_id=source.operation_id,
            input_id=source.input_id,
            analysis_id=analysis.metadata.analysis_id,
            entity_id=entity.entity_id,
            kind=source.kind,
        )
        local_id = uuid5(
            _LOCAL_NAMESPACE,
            f"{scope_key}/{source.kind}/{source.input_id}/{ref.analysis_id}/{ref.entity_id}",
        )
        entity_mentions = tuple(mentions[item] for item in entity.mention_ids)
        projected = GraphEntity.model_construct(
            reference=ref, canonical_id=local_id, entity=entity, mentions=entity_mentions
        )
        entity_shape = (
            entity.entity_type,
            tuple(sorted({excerpt(mention.source_span) for mention in entity_mentions})),
        )
        names = {}
        entity_type = _type_key(entity.entity_type)
        for mention in entity_mentions:
            span = mention.source_span
            if span.end - span.start > 256 or _type_key(mention.entity_type) != entity_type:
                continue
            name = normalize_identity_name(data.text[span.start : span.end])
            if name:
                names.setdefault(
                    name,
                    MentionEvidenceReference(
                        entity=ref, mention_id=mention.mention_id, source_span=span
                    ),
                )
        facts.names[ref.local_key] = tuple(names.items())
        endpoint_shapes[entity.entity_id] = sha256(repr(entity_shape).encode()).digest()
        by_id[entity.entity_id] = projected
        facts.entities.append(projected)

    for statement in analysis.statements:
        budget.charge(
            len(statement.source_spans) + len(statement.derived_from), len(statement.predicate)
        )
        subject = by_id[statement.subject.entity_id]
        target = (
            by_id[statement.object.entity_id]
            if isinstance(statement.object, EntityReference)
            else None
        )
        claim = GraphClaim.model_construct(
            source=source,
            statement=statement,
            subject=subject.reference,
            object_entity=target.reference if target is not None else None,
            subject_canonical_id=subject.canonical_id,
            object_canonical_id=target.canonical_id if target is not None else None,
        )
        facts.claims.append(claim)
        if not claim.eligible:
            continue
        if isinstance(statement.object, LiteralValue):
            value = statement.object.value
            if isinstance(value, str):
                budget.charge(codepoints=len(value))
            object_shape = ("literal", statement.object.datatype.value, value)
        else:
            object_shape = ("entity", endpoint_shapes[statement.object.entity_id])
        citation = (
            endpoint_shapes[statement.subject.entity_id],
            statement.predicate,
            object_shape,
            tuple(sorted({excerpt(span) for span in statement.source_spans})),
        )
        facts.citations[claim_key(claim)] = sha256(repr(citation).encode()).digest()
    return facts


def _view(
    facts: tuple[_SourceFacts, ...],
    resolution: EntityResolutionView,
) -> GraphView:
    canonical = {
        member.local_key: entity.canonical_id
        for entity in resolution.canonical_entities
        for member in entity.members
    }
    entities = tuple(
        entity.model_copy(update={"canonical_id": canonical[entity.reference.local_key]})
        if entity.reference.local_key in canonical
        else entity
        for fact in facts
        for entity in fact.entities
    )
    claims = tuple(
        claim.model_copy(
            update={
                "subject_canonical_id": canonical.get(
                    claim.subject.local_key, claim.subject_canonical_id
                ),
                "object_canonical_id": (
                    canonical.get(claim.object_entity.local_key, claim.object_canonical_id)
                    if claim.object_entity is not None
                    else None
                ),
            }
        )
        if canonical
        else claim
        for fact in facts
        for claim in fact.claims
    )
    coverage = resolution.coverage
    if coverage is CoverageStatus.FAILED and (entities or claims):
        coverage = CoverageStatus.PARTIAL
    return GraphView.model_construct(
        sources=tuple(fact.source for fact in facts),
        entities=entities,
        claims=claims,
        links=tuple(
            link for link in resolution.links if link.status is not IdentityLinkStatus.NO_MATCH
        ),
        coverage=coverage,
        coverage_issues=resolution.coverage_issues,
        identity_issues=resolution.identity_issues,
    )


def _exclusions(
    view: GraphView, resolution: EntityResolutionView
) -> dict[CanonicalPair, IdentityLink]:
    projected_ids = {entity.reference.local_key: entity.canonical_id for entity in view.entities}
    return {
        frozenset((projected_ids[link.left.local_key], projected_ids[link.right.local_key])): link
        for link in resolution.links
        if link.status is IdentityLinkStatus.NO_MATCH
    }


def project(
    snapshot: EvidenceSnapshot,
    history: EntityResolutionView,
    preview: EntityResolutionView | None,
    pending: PendingExposure | None,
    limits: GraphLimits,
) -> Projection:
    budget = _ProjectionBudget(limits.max_projection_items, limits.max_text_codepoints)
    history_facts = []
    for record in snapshot.confirmed:
        receipt, analysis = record.receipt, record.analysis
        source = GraphSource.model_construct(
            scope=receipt.scope,
            operation_id=receipt.operation_id,
            event_id=receipt.event_id,
            input_id=record.input.input_id,
            analysis_id=receipt.actual_analysis_id,
            kind=EntityEvidenceKind.CONFIRMED,
            observed_at=receipt.observed_at,
            sequence=receipt.sequence,
            analysis_status=receipt.actual_analysis_status,
            analysis_issues=analysis.issues if analysis is not None else (),
        )
        history_facts.append(_materialize(source, record.input, analysis, budget))
    facts = tuple(history_facts)
    roots = {fact.source.operation_id: fact.root for fact in facts}
    citations = {key: citation for fact in facts for key, citation in fact.citations.items()}
    history_view = _view(facts, history)
    historical_names = {key: names for fact in facts for key, names in fact.names.items()}
    historical_exclusions = _exclusions(history_view, history)
    if pending is None or preview is None:
        return Projection(
            history_view,
            None,
            None,
            roots,
            citations,
            {},
            {},
            False,
            historical_names,
            historical_exclusions,
        )

    analysis = pending.analysis
    source = GraphSource.model_construct(
        scope=pending.scope,
        operation_id=pending.operation_id,
        event_id=pending.event_id,
        input_id=pending.input.input_id,
        analysis_id=analysis.metadata.analysis_id if analysis is not None else None,
        kind=EntityEvidenceKind.PENDING,
        observed_at=pending.observed_at,
        sequence=None,
        analysis_status=analysis.status if analysis is not None else None,
        analysis_issues=analysis.issues if analysis is not None else (),
    )
    current_fact = _materialize(source, pending.input, analysis, budget)
    repeated_current = current_fact.root in roots.values() or any(
        fact.source.input_id == source.input_id for fact in facts
    )
    roots[source.operation_id] = current_fact.root
    citations.update(current_fact.citations)
    current_issues = _current_coverage(source)
    current_resolution = EntityResolutionView(
        coverage=CoverageStatus.FAILED if current_issues else CoverageStatus.COMPLETE,
        coverage_issues=current_issues,
    )
    combined = _view((*facts, current_fact), preview)
    exclusions = _exclusions(combined, preview)
    entity_bindings = {}
    if not repeated_current:
        combined = _mark_novel_claims(combined, citations, exclusions, budget)
        entity_bindings = _entity_bindings(combined, roots, exclusions)
    return Projection(
        history_view,
        _view((current_fact,), current_resolution),
        combined,
        roots,
        citations,
        exclusions,
        entity_bindings,
        repeated_current,
        {**historical_names, **current_fact.names},
        historical_exclusions,
    )


def _current_coverage(source: GraphSource) -> tuple[CoverageIssue, ...]:
    issue = _CURRENT_ANALYSIS_ISSUES.get(source.analysis_status)
    return (issue,) if issue is not None else ()


def _mark_novel_claims(
    combined: GraphView,
    citations: dict[ClaimKey, bytes],
    exclusions: Collection[CanonicalPair],
    budget: _ProjectionBudget,
) -> GraphView:
    def claim_shape(claim: GraphClaim) -> tuple[str, UUID, UUID | ValueKey | None]:
        return (
            claim.statement.predicate,
            claim.subject_canonical_id,
            claim.object_canonical_id or value_key(claim),
        )

    historical_shapes = set()
    historical_citations: dict[bytes, list[GraphClaim]] = {}
    for claim in combined.claims:
        if claim.eligible and claim.source.kind is EntityEvidenceKind.CONFIRMED:
            historical_shapes.add(claim_shape(claim))
            historical_citations.setdefault(citations[claim_key(claim)], []).append(claim)

    def is_novel(claim: GraphClaim) -> bool:
        if claim_shape(claim) in historical_shapes:
            return False
        for previous in historical_citations.get(citations[claim_key(claim)], ()):
            budget.charge(1)
            if not distinct_endpoints(claim, previous, exclusions):
                return False
        return True

    return combined.model_copy(
        update={
            "claims": tuple(
                claim.model_copy(update={"novel_current": True})
                if claim.eligible
                and claim.source.kind is EntityEvidenceKind.PENDING
                and is_novel(claim)
                else claim
                for claim in combined.claims
            )
        }
    )


def _entity_bindings(
    combined: GraphView, roots: dict[UUID, bytes], exclusions: Collection[CanonicalPair]
) -> dict[LocalEntityKey, bytes]:
    excluded = {endpoint for exclusion in exclusions for endpoint in exclusion}
    matched = set()
    for link in combined.links:
        if link.status is IdentityLinkStatus.MATCH:
            matched.update((link.left.local_key, link.right.local_key))
    bindings = {}
    positions: dict[UUID, int] = {}
    for entity in combined.entities:
        ref = entity.reference
        if ref.local_key in bindings:
            continue
        position = positions.get(ref.operation_id, 0)
        positions[ref.operation_id] = position + 1
        if entity.canonical_id in excluded or ref.local_key in matched:
            bindings[ref.local_key] = entity.canonical_id.bytes
            continue
        spans = tuple(sorted({(m.source_span.start, m.source_span.end) for m in entity.mentions}))
        original_slot = spans or (position,)
        evidence = (roots[ref.operation_id], entity.entity.entity_type, original_slot)
        bindings[ref.local_key] = sha256(repr(evidence).encode()).digest()
    return bindings


def empty_view(
    coverage_issues: tuple[CoverageIssue, ...],
    identity_issues: tuple[IdentityIssue, ...] = (),
) -> GraphView:
    return GraphView(
        coverage=CoverageStatus.FAILED,
        coverage_issues=coverage_issues,
        identity_issues=identity_issues,
    )
