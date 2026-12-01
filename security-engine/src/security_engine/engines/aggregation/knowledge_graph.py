"""Read-only, scope-bound knowledge graphs and incremental candidate retrieval."""

from dataclasses import dataclass, field
from threading import RLock
from weakref import ReferenceType, ref

from security_engine.core.models import (
    CoverageIssue,
    CoverageStatus,
    EntityResolutionResult,
    EvidenceSnapshot,
    IdentityAuthoritySnapshot,
    IdentityInvalidationReason,
    IdentityIssue,
    InputData,
    PendingExposure,
    ScopeKey,
)
from security_engine.storage.evidence import EvidenceStoreError, InMemoryEvidenceStore

from ._graph_models import (
    CandidateRetrievalResult,
    GraphClaim,
    GraphIssue,
    GraphLimits,
    GraphRevalidation,
    KnowledgeGraphSnapshot,
)
from ._graph_projection import (
    Projection,
    ProjectionLimitReached,
    coverage_status,
    empty_view,
    project,
)
from ._graph_search import SearchIndex
from .entity_resolution import EntityResolver, _withdrawn


@dataclass(frozen=True)
class _IssuedGraph:
    snapshot: ReferenceType[KnowledgeGraphSnapshot] = field(repr=False)
    resolution: EntityResolutionResult | None = field(repr=False)
    index: SearchIndex | None = field(repr=False)
    projection: Projection | None = field(repr=False)


class KnowledgeGraphRetriever:
    """Retrieve structural combinations from an exact staged outbound input.

    The authority snapshot must come from the caller's trusted identity provider.
    Reuse an issued graph only with the latest authority and exact pending payload.
    """

    def __init__(self, store: InMemoryEvidenceStore, *, limits: GraphLimits | None = None) -> None:
        self._store = store
        self._resolver = EntityResolver(store)
        self._limits = GraphLimits.model_validate(limits) if limits is not None else GraphLimits()
        self._issued: dict[int, _IssuedGraph] = {}
        self._lock = RLock()

    def build(
        self,
        scope: ScopeKey | None,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
    ) -> KnowledgeGraphSnapshot:
        evidence = self._store.snapshot(scope)
        try:
            resolution = self._resolver.resolve(scope, authority=authority, current=current)
        except EvidenceStoreError:
            return self._stale_build(scope, evidence)
        if evidence.token != resolution.token:
            return self._stale_build(scope, evidence)
        admitted = current if resolution.pending_binding is not None else None
        issues = set()
        if current is not None and admitted is None:
            issues.add(GraphIssue.PENDING_UNAVAILABLE)
        projection = None
        index = None
        try:
            projection = project(
                evidence, resolution.history, resolution.preview, admitted, self._limits
            )
            if projection.combined is not None:
                index = SearchIndex(projection)
        except ProjectionLimitReached:
            issues.add(GraphIssue.PROJECTION_LIMIT)

        token = resolution.token
        if token is not None and not self._store.snapshot_is_current(token, pending=admitted):
            if admitted is None or not self._store.snapshot_is_current(token):
                return self._stale_build(scope, evidence)
            issues.add(GraphIssue.PENDING_UNAVAILABLE)
            index = None
        if projection is None:
            history = empty_view(
                resolution.history.coverage_issues, resolution.history.identity_issues
            )
        else:
            history = projection.history
        combined = projection if index is not None else None
        snapshot = KnowledgeGraphSnapshot.model_construct(
            scope=resolution.scope,
            token=token,
            authority_revision=resolution.authority_revision,
            history=history,
            current=combined.current if combined is not None else None,
            combined=combined.combined if combined is not None else None,
            issues=tuple(sorted(issues)),
        )
        return self._issue(snapshot, resolution, index, projection if not issues else None)

    def _inference_projection(self, snapshot: KnowledgeGraphSnapshot) -> Projection | None:
        issued = self._lookup(snapshot)
        return issued.projection if issued is not None else None

    def _inference_evidence_input(
        self,
        snapshot: KnowledgeGraphSnapshot,
        claim: GraphClaim,
        current: PendingExposure,
    ) -> InputData | None:
        """Resolve a selected claim from an already checked, issued projection."""
        source = claim.source
        if snapshot.scope != source.scope or snapshot.token is None:
            return None
        reference = claim.evidence_reference
        if reference is not None:
            try:
                resolved = self._store.resolve(source.scope, reference, snapshot.token)
            except EvidenceStoreError:
                return None
            if (
                resolved.receipt.event_id == source.event_id
                and resolved.statement == claim.statement
            ):
                return resolved.input
            return None
        analysis = current.analysis
        if (
            analysis is not None
            and current.scope == source.scope
            and current.operation_id == source.operation_id
            and current.event_id == source.event_id
            and current.input.input_id == source.input_id
            and analysis.metadata.analysis_id == source.analysis_id
            and claim.statement in analysis.statements
        ):
            return current.input
        return None

    def is_current(
        self,
        snapshot: KnowledgeGraphSnapshot,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
    ) -> bool:
        issued = self._lookup(snapshot)
        return (
            issued is not None
            and GraphIssue.PENDING_UNAVAILABLE not in snapshot.issues
            and self._valid(issued, authority, current)
        )

    def retrieve(
        self,
        snapshot: KnowledgeGraphSnapshot,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
    ) -> CandidateRetrievalResult:
        issued = self._lookup(snapshot)
        if issued is None:
            return self._stale_result()
        if snapshot.token is None:
            return _empty_result(snapshot, issued)
        if GraphIssue.PENDING_UNAVAILABLE in snapshot.issues:
            if not self._valid(issued, authority, None, history_only=True):
                return self._stale_result(snapshot)
            return _empty_result(snapshot, issued)
        if not self._valid(issued, authority, current):
            return self._stale_result(snapshot)
        if issued.index is None:
            return _empty_result(snapshot, issued)

        found = issued.index.search(self._limits)
        if not self._valid(issued, authority, current):
            return self._stale_result(snapshot, work_items=found.work_items)
        graph = snapshot.combined
        assert graph is not None
        issues = tuple(sorted(found.issues.union(snapshot.issues)))
        # All nested values were validated by the projection and search. Preserve
        # the exact issued snapshot without walking the historical graph again.
        return CandidateRetrievalResult.model_construct(
            snapshot=snapshot,
            confirmed=tuple(found.confirmed),
            potential=tuple(found.potential),
            coverage=coverage_status(graph, extra_gap=bool(issues)),
            coverage_issues=graph.coverage_issues,
            identity_issues=graph.identity_issues,
            issues=issues,
            work_items=found.work_items,
        )

    def evaluate(
        self,
        scope: ScopeKey | None,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
    ) -> CandidateRetrievalResult:
        snapshot = self.build(scope, authority=authority, current=current)
        return self.retrieve(snapshot, authority=authority, current=current)

    def revalidate(
        self,
        previous: KnowledgeGraphSnapshot,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
    ) -> GraphRevalidation:
        issued = self._lookup(previous)
        if issued is None:
            raise ValueError("graph snapshot was not issued by this retriever")
        snapshot = self.build(previous.scope, authority=authority, current=current)
        earlier = issued.resolution
        latest = self._lookup(snapshot)
        assert latest is not None
        updated = latest.resolution
        reasons = []
        if previous.token != snapshot.token or GraphIssue.STALE_SNAPSHOT in snapshot.issues:
            reasons.append(IdentityInvalidationReason.HISTORY_SNAPSHOT_CHANGED)
        withdrawn_history = withdrawn_preview = ()
        if earlier is not None and updated is not None:
            if earlier.authority_binding != updated.authority_binding:
                reasons.append(IdentityInvalidationReason.AUTHORITY_CHANGED)
            same_pending = earlier.pending_binding == updated.pending_binding and (
                previous.current is None
            ) == (snapshot.current is None)
            if not same_pending:
                reasons.append(IdentityInvalidationReason.PENDING_CHANGED)
            withdrawn_history = _withdrawn(earlier.history, updated.history)
            withdrawn_preview = _withdrawn(
                earlier.preview, updated.preview if same_pending else None
            )
            if withdrawn_history or withdrawn_preview:
                reasons.append(IdentityInvalidationReason.SUPPORT_NO_LONGER_CONFIRMED)
        return GraphRevalidation.model_construct(
            snapshot=snapshot,
            invalidated_by=tuple(reasons),
            withdrawn_history=withdrawn_history,
            withdrawn_preview=withdrawn_preview,
        )

    def _valid(
        self,
        issued: _IssuedGraph,
        authority: IdentityAuthoritySnapshot | None,
        current: PendingExposure | None,
        *,
        history_only: bool = False,
    ) -> bool:
        resolution = issued.resolution
        if resolution is None:
            return False
        if authority is not None and authority.scope != resolution.scope:
            return False
        if current is not None and current.scope != resolution.scope:
            return False
        if history_only:
            resolution = resolution.model_copy(update={"preview": None, "pending_binding": None})
        return self._resolver.is_current(resolution, authority=authority, current=current)

    def _lookup(self, snapshot: KnowledgeGraphSnapshot) -> _IssuedGraph | None:
        with self._lock:
            issued = self._issued.get(id(snapshot))
            if issued is not None and issued.snapshot() is snapshot:
                return issued
        return None

    def _issue(
        self,
        snapshot: KnowledgeGraphSnapshot,
        resolution: EntityResolutionResult | None,
        index: SearchIndex | None,
        projection: Projection | None = None,
    ) -> KnowledgeGraphSnapshot:
        key = id(snapshot)
        owner = ref(self)

        def clear(reference: ReferenceType[KnowledgeGraphSnapshot]) -> None:
            retriever = owner()
            if retriever is not None:
                with retriever._lock:
                    issued = retriever._issued.get(key)
                    if issued is not None and issued.snapshot is reference:
                        del retriever._issued[key]

        with self._lock:
            self._issued[key] = _IssuedGraph(ref(snapshot, clear), resolution, index, projection)
        return snapshot

    def _stale_build(
        self, scope: ScopeKey | None, evidence: EvidenceSnapshot
    ) -> KnowledgeGraphSnapshot:
        snapshot = KnowledgeGraphSnapshot.model_construct(
            scope=scope,
            token=None,
            history=empty_view(evidence.issues),
            issues=(GraphIssue.STALE_SNAPSHOT,),
        )
        return self._issue(snapshot, None, None)

    @staticmethod
    def _stale_result(
        previous: KnowledgeGraphSnapshot | None = None, *, work_items: int = 0
    ) -> CandidateRetrievalResult:
        scope = previous.scope if previous is not None else None
        graph = (previous.combined or previous.history) if previous is not None else None
        issues = graph.coverage_issues if graph is not None else ()
        identity_issues = graph.identity_issues if graph is not None else ()
        snapshot = KnowledgeGraphSnapshot.model_construct(
            scope=scope,
            token=None,
            history=empty_view(issues, identity_issues),
            issues=(GraphIssue.STALE_SNAPSHOT,),
        )
        return CandidateRetrievalResult.model_construct(
            snapshot=snapshot,
            coverage=CoverageStatus.FAILED,
            coverage_issues=issues,
            identity_issues=identity_issues,
            issues=snapshot.issues,
            work_items=work_items,
        )


def _empty_result(
    snapshot: KnowledgeGraphSnapshot, issued: _IssuedGraph
) -> CandidateRetrievalResult:
    coverage_issues: tuple[CoverageIssue, ...] = snapshot.history.coverage_issues
    identity_issues: tuple[IdentityIssue, ...] = snapshot.history.identity_issues
    if issued.resolution is not None and issued.resolution.preview is not None:
        coverage_issues = issued.resolution.preview.coverage_issues
        identity_issues = issued.resolution.preview.identity_issues
    return CandidateRetrievalResult.model_construct(
        snapshot=snapshot,
        coverage=CoverageStatus.FAILED if snapshot.issues else snapshot.history.coverage,
        coverage_issues=coverage_issues,
        identity_issues=identity_issues,
        issues=snapshot.issues,
    )
