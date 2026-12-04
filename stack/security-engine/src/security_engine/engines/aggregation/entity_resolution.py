"""Resolve cross-input entity identity within one verified exposure scope."""

import hmac
from collections import defaultdict
from itertools import combinations
from secrets import token_bytes
from uuid import UUID, uuid5

from security_engine.core.models import (
    AnalysisStatus,
    BaseSchema,
    CanonicalEntity,
    CoverageIssue,
    CoverageStatus,
    EntityEvidenceKind,
    EntityResolutionResult,
    EntityResolutionView,
    IdentityAuthoritySnapshot,
    IdentityInvalidationReason,
    IdentityIssue,
    IdentityLink,
    IdentityLinkStatus,
    IdentityReason,
    IdentityRevalidation,
    IdentitySupport,
    PendingExposure,
    ScopeKey,
    VerifiedIdentifier,
)
from security_engine.storage.evidence import EvidenceStoreError, InMemoryEvidenceStore

from ._identity_candidates import (
    Appearance,
    EvidenceBudget,
    EvidenceLimitReached,
    Pair,
    Source,
    assess_pair,
    candidate_pairs,
    collect_appearances,
    conflicting_anchors,
    distinct_sources,
)

_CANONICAL_NAMESPACE = UUID("a9d4525f-1e8f-495c-9be4-ff2884627079")
_MAX_ENTITIES = 2000
_MAX_STATEMENTS = 6000
_CURRENT_ANALYSIS_ISSUES = {
    None: CoverageIssue.ANALYSIS_MISSING,
    AnalysisStatus.PARTIAL: CoverageIssue.ANALYSIS_PARTIAL,
    AnalysisStatus.FAILED: CoverageIssue.ANALYSIS_FAILED,
}
_CONFLICT_REASONS = frozenset(
    {
        IdentityReason.IDENTIFIER_COLLISION,
        IdentityReason.TYPE_MISMATCH,
        IdentityReason.OPPOSED_CONTEXT,
    }
)


class EntityResolver:
    """Read-only projections of a store snapshot and trusted authority revision.

    The caller obtains fresh authority data from its trusted identity provider.
    Neither extracted data nor a caller-provided evidence snapshot grants authority.
    """

    def __init__(
        self,
        store: InMemoryEvidenceStore,
        *,
        max_candidate_pairs: int = 1000,
        max_evidence_items: int = 20_000,
    ) -> None:
        if any(
            type(limit) is not int or limit < 1
            for limit in (max_candidate_pairs, max_evidence_items)
        ):
            raise ValueError("resolution limits must be positive integers")
        self._store = store
        self._max_candidate_pairs = max_candidate_pairs
        self._max_evidence_items = max_evidence_items
        self._binding_key = token_bytes(32)

    def resolve(
        self,
        scope: ScopeKey | None,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
    ) -> EntityResolutionResult:
        scope, authority, current = self._validate_inputs(scope, authority, current)
        snapshot = self._store.snapshot(scope)
        assertions = authority.assertions if authority is not None else ()
        sources = tuple(
            Source(record.receipt.operation_id, EntityEvidenceKind.CONFIRMED, record.analysis)
            for record in snapshot.confirmed
            if record.analysis is not None
        )
        history = self._resolve_view(scope, sources, assertions, snapshot.issues)
        preview = None
        token = snapshot.token
        pending = None
        if (
            current is not None
            and token is not None
            and self._store.snapshot_is_current(token, pending=current)
        ):
            pending = current
            preview = self._resolve_preview(current, sources, assertions, snapshot.issues)
        authority_binding = self._binding(authority)
        pending_binding = self._binding(pending)
        if current is not None and pending_binding is None:
            preview = _unavailable_pending(snapshot.issues)
        result = EntityResolutionResult(
            scope=scope,
            token=token,
            authority_revision=authority.revision if authority is not None else None,
            authority_binding=authority_binding,
            pending_binding=pending_binding,
            history=history,
            preview=preview,
        )
        if token is None or self._store.snapshot_is_current(token, pending=pending):
            return result
        if pending is not None and self._store.snapshot_is_current(token):
            return result.model_copy(
                update={"pending_binding": None, "preview": _unavailable_pending(snapshot.issues)}
            )
        raise EvidenceStoreError("history changed during identity resolution")

    def is_current(
        self,
        result: EntityResolutionResult,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
    ) -> bool:
        """Check a result issued by this resolver against current trusted inputs."""
        _, authority, current = self._validate_inputs(result.scope, authority, current)
        if result.token is None or result.scope != result.token.scope:
            return False
        if result.authority_binding != self._binding(authority):
            return False
        if (result.preview is None) != (current is None):
            return False
        if result.pending_binding != self._binding(current):
            return False
        return self._store.snapshot_is_current(result.token, pending=current)

    def revalidate(
        self,
        previous: EntityResolutionResult,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
    ) -> IdentityRevalidation:
        """Recompute, then identify previous confirmed and temporary links withdrawn."""
        result = self.resolve(previous.scope, authority=authority, current=current)
        reasons = []
        if previous.token != result.token:
            reasons.append(IdentityInvalidationReason.HISTORY_SNAPSHOT_CHANGED)
        if previous.authority_binding != result.authority_binding:
            reasons.append(IdentityInvalidationReason.AUTHORITY_CHANGED)
        same_pending = previous.pending_binding == result.pending_binding
        if not same_pending:
            reasons.append(IdentityInvalidationReason.PENDING_CHANGED)
        withdrawn_history = _withdrawn(previous.history, result.history)
        withdrawn_preview = _withdrawn(previous.preview, result.preview if same_pending else None)
        if withdrawn_history or withdrawn_preview:
            reasons.append(IdentityInvalidationReason.SUPPORT_NO_LONGER_CONFIRMED)
        return IdentityRevalidation(
            result=result,
            invalidated_by=tuple(reasons),
            withdrawn_history=withdrawn_history,
            withdrawn_preview=withdrawn_preview,
        )

    @staticmethod
    def _validate_inputs(
        scope: ScopeKey | None,
        authority: IdentityAuthoritySnapshot | None,
        current: PendingExposure | None,
    ) -> tuple[ScopeKey | None, IdentityAuthoritySnapshot | None, PendingExposure | None]:
        if scope is not None:
            scope = ScopeKey.model_validate(scope)
        if authority is not None:
            authority = IdentityAuthoritySnapshot.model_validate(authority)
            if authority.scope != scope:
                raise ValueError("identity authority does not match the verified scope")
        if current is not None:
            current = PendingExposure.model_validate(current)
            if current.scope != scope:
                raise ValueError("pending evidence does not match the verified scope")
        return scope, authority, current

    def _binding(self, value: BaseSchema | None) -> str | None:
        if value is None:
            return None
        return hmac.digest(self._binding_key, value.model_dump_json().encode(), "sha256").hex()

    def _resolve_preview(
        self,
        current: PendingExposure,
        sources: tuple[Source, ...],
        assertions: tuple[VerifiedIdentifier, ...],
        coverage_issues: tuple[CoverageIssue, ...],
    ) -> EntityResolutionView:
        analysis = current.analysis
        issue = _CURRENT_ANALYSIS_ISSUES.get(analysis.status if analysis is not None else None)
        if analysis is not None:
            sources += (Source(current.operation_id, EntityEvidenceKind.PENDING, analysis),)
        if issue is not None:
            coverage_issues = tuple(sorted({*coverage_issues, issue}))
        return self._resolve_view(current.scope, sources, assertions, coverage_issues)

    def _resolve_view(
        self,
        scope: ScopeKey | None,
        sources: tuple[Source, ...],
        assertions: tuple[VerifiedIdentifier, ...],
        coverage_issues: tuple[CoverageIssue, ...],
    ) -> EntityResolutionView:
        if scope is None or CoverageIssue.UNVERIFIED_SCOPE in coverage_issues:
            return EntityResolutionView(
                coverage=CoverageStatus.FAILED, coverage_issues=coverage_issues
            )
        if (
            sum(len(source.analysis.entities) for source in sources) > _MAX_ENTITIES
            or sum(len(source.analysis.statements) for source in sources) > _MAX_STATEMENTS
        ):
            return EntityResolutionView(
                coverage=CoverageStatus.FAILED,
                coverage_issues=coverage_issues,
                identity_issues=(IdentityIssue.ANALYSIS_LIMIT,),
            )
        budget = EvidenceBudget(self._max_evidence_items)
        try:
            items, unavailable_assertion = collect_appearances(scope, sources, assertions, budget)
            pairs = candidate_pairs(items, self._max_candidate_pairs, budget)
            links, groups, issues = (
                _link_items(items, pairs, _alternate_analyses(sources), budget)
                if pairs is not None
                else ((), [], {IdentityIssue.CANDIDATE_LIMIT})
            )
        except EvidenceLimitReached as exc:
            return EntityResolutionView(
                coverage=CoverageStatus.FAILED,
                coverage_issues=coverage_issues,
                identity_issues=(exc.issue,),
            )
        if unavailable_assertion:
            issues.add(IdentityIssue.AUTHORITY_REFERENCE_UNAVAILABLE)
        coverage = CoverageStatus.COMPLETE
        if coverage_issues or issues:
            coverage = CoverageStatus.PARTIAL if items else CoverageStatus.FAILED
        return EntityResolutionView(
            canonical_entities=_canonical_entities(scope, items, groups),
            links=links,
            coverage=coverage,
            coverage_issues=coverage_issues,
            identity_issues=tuple(sorted(issues)),
        )


def _alternate_analyses(sources: tuple[Source, ...]) -> set[UUID]:
    by_input: dict[UUID, set[UUID]] = defaultdict(set)
    for source in sources:
        by_input[source.analysis.input.input_id].add(source.analysis.metadata.analysis_id)
    return {input_id for input_id, versions in by_input.items() if len(versions) > 1}


def _unavailable_pending(coverage_issues: tuple[CoverageIssue, ...]) -> EntityResolutionView:
    return EntityResolutionView(
        coverage=CoverageStatus.FAILED,
        coverage_issues=coverage_issues,
        identity_issues=(IdentityIssue.PENDING_UNAVAILABLE,),
    )


def _components(adjacency: dict[int, set[int]]) -> list[tuple[int, ...]]:
    remaining = set(adjacency)
    components = []
    for start in sorted(adjacency):
        if start not in remaining:
            continue
        component = {start}
        remaining.remove(start)
        pending = [start]
        while pending:
            neighbors = adjacency[pending.pop()] & remaining
            remaining.difference_update(neighbors)
            component.update(neighbors)
            pending.extend(neighbors)
        components.append(tuple(sorted(component)))
    return components


def _link_items(
    items: list[Appearance], pairs: set[Pair], alternate_analyses: set[UUID], budget: EvidenceBudget
) -> tuple[tuple[IdentityLink, ...], list[tuple[int, ...]], set[IdentityIssue]]:
    adjacency: dict[int, set[int]] = defaultdict(set)
    supports: dict[Pair, tuple[IdentitySupport, ...]] = {}
    rejected: set[Pair] = set()
    eligible: set[Pair] = set()
    issues: set[IdentityIssue] = set()
    internal_conflicts = {i for i, item in enumerate(items) if conflicting_anchors(item, item)}
    if internal_conflicts:
        issues.add(IdentityIssue.IDENTITY_CONFLICT)
    if alternate_analyses:
        issues.add(IdentityIssue.AMBIGUOUS_SOURCE)
    for pair in sorted(pairs):
        i, j = pair
        left, right = items[i], items[j]
        shared = not left.anchors.keys().isdisjoint(right.anchors)
        if shared:
            adjacency[i].add(j)
            adjacency[j].add(i)
        if not distinct_sources(left, right):
            if shared:
                issues.add(IdentityIssue.AMBIGUOUS_SOURCE)
            continue
        supports[pair] = assess_pair(left, right, budget)
        reasons = {support.reason for support in supports[pair]}
        has_conflict = not reasons.isdisjoint(_CONFLICT_REASONS)
        ambiguous = left.reference.input_id in alternate_analyses or (
            right.reference.input_id in alternate_analyses
        )
        if ambiguous:
            supports[pair] += (IdentitySupport(reason=IdentityReason.AMBIGUOUS_CANDIDATES),)
        # A context-only candidate with mutually exclusive trusted identifiers
        # is evidence of distinct entities, not a contradiction in identity.
        # Preserve conflict/hold for shared names, raw identifiers, competing
        # authorities, incomplete sources, opposed contexts, or mixed anchors.
        proven_distinct = (
            not shared and not ambiguous
            and i not in internal_conflicts and j not in internal_conflicts
            and IdentityReason.IDENTIFIER_COLLISION in reasons
            and IdentityReason.SHARED_CONTEXT in reasons
            and reasons <= {IdentityReason.IDENTIFIER_COLLISION,
                            IdentityReason.SHARED_CONTEXT,
                            IdentityReason.INSUFFICIENT_EVIDENCE}
        )
        if proven_distinct:
            rejected.add(pair)
            continue
        if has_conflict:
            issues.add(IdentityIssue.IDENTITY_CONFLICT)
        if shared and not (
            has_conflict or ambiguous or IdentityReason.INCOMPLETE_ENDPOINT in reasons
        ):
            eligible.add(pair)
        elif (
            not shared
            and not ambiguous
            and i not in internal_conflicts
            and j not in internal_conflicts
            and IdentityReason.INCOMPLETE_ENDPOINT not in reasons
            and IdentityReason.IDENTIFIER_COLLISION in reasons
        ):
            rejected.add(pair)

    groups = []
    held: dict[int, IdentityReason] = {}
    for component in _components(adjacency):
        if all(pair in eligible for pair in combinations(component, 2)):
            groups.append(component)
        else:
            reason = IdentityReason.AMBIGUOUS_CANDIDATES
            if any(
                items[i].anchors.keys().isdisjoint(items[j].anchors)
                for i, j in combinations(component, 2)
            ):
                reason = IdentityReason.PAIRWISE_SUPPORT_MISSING
            held.update(dict.fromkeys(component, reason))

    links = []
    for pair, support in supports.items():
        i, j = pair
        if pair in eligible and i not in held:
            status = IdentityLinkStatus.MATCH
        elif pair in rejected:
            status = IdentityLinkStatus.NO_MATCH
        else:
            status = IdentityLinkStatus.UNRESOLVED
            issues.add(IdentityIssue.UNRESOLVED_CANDIDATES)
            if pair in eligible:
                support += (IdentitySupport(reason=held[i]),)
        links.append(
            IdentityLink(
                left=items[i].reference, right=items[j].reference, status=status, support=support
            )
        )
    return tuple(links), groups, issues


def _canonical_entities(
    scope: ScopeKey, items: list[Appearance], groups: list[tuple[int, ...]]
) -> tuple[CanonicalEntity, ...]:
    already_grouped = {i for group in groups for i in group}
    groups = [*groups, *((i,) for i in range(len(items)) if i not in already_grouped)]
    scope_key = scope.model_dump_json()
    canonical = []
    for group in sorted(groups):
        members = [items[i] for i in group]
        keys = sorted(
            f"{ref.kind.value}:{ref.input_id}:{ref.analysis_id}:{ref.entity_id}"
            for item in members
            for ref in (item.reference,)
        )
        canonical.append(
            CanonicalEntity(
                canonical_id=uuid5(_CANONICAL_NAMESPACE, f"{scope_key}/{','.join(keys)}"),
                entity_type=members[0].entity_type,
                members=tuple(ref for item in members for ref in item.references),
                mentions=tuple(ref for item in members for ref in item.mentions),
                normalized_names=tuple(sorted({name for item in members for name in item.names})),
            )
        )
    return tuple(canonical)


def _withdrawn(
    previous: EntityResolutionView | None, current: EntityResolutionView | None
) -> tuple[IdentityLink, ...]:
    if previous is None:
        return ()
    current_matches = (
        {
            frozenset((link.left, link.right))
            for link in current.links
            if link.status is IdentityLinkStatus.MATCH
        }
        if current is not None
        else set()
    )
    return tuple(
        link
        for link in previous.links
        if link.status is IdentityLinkStatus.MATCH
        and frozenset((link.left, link.right)) not in current_matches
    )
