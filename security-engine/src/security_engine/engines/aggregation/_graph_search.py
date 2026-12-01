"""Bounded joins over current evidence and scoped historical postings."""

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import chain
from uuid import UUID

from security_engine.core.models import (
    CrossInputEntityReference,
    EntityEvidenceKind,
    IdentityLink,
    IdentityLinkStatus,
)

from ._graph_models import (
    CandidateKind,
    CandidateMode,
    CombinationCandidate,
    GraphClaim,
    GraphIssue,
    GraphLimits,
)
from ._graph_projection import (
    LocalEntityKey,
    Projection,
    ValueKey,
    claim_key,
    distinct_endpoints,
    value_key,
)

type _Join = tuple[IdentityLink, ...]


@dataclass(frozen=True)
class _Incident:
    claim: GraphClaim = field(repr=False)
    at_subject: bool

    @property
    def ref(self) -> CrossInputEntityReference:
        if self.at_subject:
            return self.claim.subject
        assert self.claim.object_entity is not None
        return self.claim.object_entity

    @property
    def canonical_id(self) -> UUID:
        if self.at_subject:
            return self.claim.subject_canonical_id
        assert self.claim.object_canonical_id is not None
        return self.claim.object_canonical_id

    @property
    def opposite_id(self) -> UUID | None:
        return (
            self.claim.object_canonical_id if self.at_subject else self.claim.subject_canonical_id
        )


class SearchIndex:
    def __init__(self, projection: Projection) -> None:
        self._projection = projection
        self._seeds: list[GraphClaim] = []
        self._canonical: dict[UUID, dict[tuple[bool, str], list[_Incident]]] = defaultdict(dict)
        self._local: dict[LocalEntityKey, list[_Incident]] = defaultdict(list)
        self._values: dict[ValueKey, list[GraphClaim]] = defaultdict(list)
        self._matches: dict[frozenset[LocalEntityKey], IdentityLink] = {}
        self._unresolved: dict[
            UUID, list[tuple[LocalEntityKey, LocalEntityKey, UUID, IdentityLink]]
        ] = defaultdict(list)
        self._current_links: list[
            tuple[CrossInputEntityReference, CrossInputEntityReference, IdentityLink]
        ] = []
        joined = projection.combined
        if joined is None or projection.repeated_current:
            return
        projected_ids = {
            entity.reference.local_key: entity.canonical_id for entity in joined.entities
        }
        for claim in joined.claims:
            if not claim.eligible:
                continue
            historical = claim.source.kind is EntityEvidenceKind.CONFIRMED
            if claim.novel_current:
                self._seeds.append(claim)
            value = value_key(claim)
            if historical and value is not None:
                self._values[value].append(claim)
            self._add_incident(_Incident(claim, True))
            if claim.object_entity is not None:
                self._add_incident(_Incident(claim, False))

        for link in joined.links:
            left, right = link.left, link.right
            if link.status is IdentityLinkStatus.MATCH:
                self._matches[frozenset((left.local_key, right.local_key))] = link
            elif link.status is IdentityLinkStatus.UNRESOLVED:
                a, b = projected_ids[left.local_key], projected_ids[right.local_key]
                if a == b or frozenset((a, b)) in projection.exclusions:
                    continue
                self._unresolved[a].append((left.local_key, right.local_key, b, link))
                self._unresolved[b].append((right.local_key, left.local_key, a, link))
            else:
                continue
            if right.kind is EntityEvidenceKind.PENDING:
                left, right = right, left
            if (
                left.kind is EntityEvidenceKind.PENDING
                and right.kind is EntityEvidenceKind.CONFIRMED
                and left.local_key not in self._local
            ):
                self._current_links.append((left, right, link))

    def _add_incident(self, incident: _Incident) -> None:
        role = incident.at_subject, incident.claim.statement.predicate
        self._canonical[incident.canonical_id].setdefault(role, []).append(incident)
        self._local[incident.ref.local_key].append(incident)

    def search(self, limits: GraphLimits) -> "_Search":
        result = _Search(limits, self._projection)
        try:
            for claim in self._seeds:
                result.charge()
                if claim.subject_canonical_id != claim.object_canonical_id:
                    self._extend(_Path.seed(claim), result)
                self._join_values(claim, result)
            self._reattribute(result)
        except _SearchLimitReached as stop:
            result.issues.add(stop.issue)
        return result

    def _extend(self, path: "_Path", result: "_Search") -> None:
        for at_left in (True, False):
            incident = path.endpoint(at_left)
            if incident is None:
                continue
            for other, links in self._neighbors(incident, path.unresolved, result):
                if not path.allows(incident, other) or not result.is_distinct(
                    other.claim, path.claims
                ):
                    continue
                extension = path.add(other, links, at_left)
                if any(
                    claim.source.kind is EntityEvidenceKind.CONFIRMED for claim in extension.claims
                ):
                    if extension.relation_depth > result.limits.max_depth:
                        result.issues.add(GraphIssue.DEPTH_LIMIT)
                        continue
                    result.offer_path(extension)
                if len(extension.claims) < 3:
                    self._extend(extension, result)

    def _neighbors(
        self,
        endpoint: _Incident,
        used_unresolved: bool,
        result: "_Search",
    ) -> Iterator[tuple[_Incident, _Join]]:
        local = endpoint.ref.local_key
        for incident in self._postings(endpoint.canonical_id):
            result.charge()
            if (join := self._match(local, incident.ref.local_key)) is not None:
                yield incident, join
        if used_unresolved:
            return
        for start, end, end_id, link in self._unresolved.get(endpoint.canonical_id, ()):
            result.charge()
            prefix = self._match(local, start)
            if prefix is None:
                continue
            for incident in self._postings(end_id):
                result.charge()
                if (suffix := self._match(end, incident.ref.local_key)) is not None:
                    yield incident, (*prefix, link, *suffix)

    def _postings(self, canonical_id: UUID) -> Iterator[_Incident]:
        return chain.from_iterable(self._canonical.get(canonical_id, {}).values())

    def _match(self, left: LocalEntityKey, right: LocalEntityKey) -> _Join | None:
        if left == right:
            return ()
        link = self._matches.get(frozenset((left, right)))
        return (link,) if link is not None else None

    def _join_values(self, current: GraphClaim, result: "_Search") -> None:
        value = value_key(current)
        if value is None:
            return
        for historical in self._values.get(value, ()):
            result.charge()
            if historical.subject_canonical_id == current.subject_canonical_id:
                continue
            if result.is_distinct(historical, (current,)):
                claims = current, historical
                result.offer(
                    (CandidateKind.VALUE_JOIN, *sorted(map(result.claim_binding, claims))),
                    CandidateKind.VALUE_JOIN,
                    claims,
                    (False, True),
                )

    def _reattribute(self, result: "_Search") -> None:
        for current, historical, link in self._current_links:
            result.charge()
            for incident in self._local.get(historical.local_key, ()):
                result.charge()
                claim = incident.claim
                if claim.object_entity is not None and result.limits.max_depth == 0:
                    result.issues.add(GraphIssue.DEPTH_LIMIT)
                    continue
                result.offer(
                    (
                        CandidateKind.REATTRIBUTION,
                        current.entity_id,
                        result.claim_binding(claim),
                        incident.at_subject,
                        link.status,
                    ),
                    CandidateKind.REATTRIBUTION,
                    (claim,),
                    (not incident.at_subject,),
                    (link,),
                    current,
                )


@dataclass(frozen=True)
class _Path:
    claims: tuple[GraphClaim, ...] = field(repr=False)
    orientation: tuple[bool, ...]
    joins: tuple[_Join, ...] = field(repr=False)
    visited: frozenset[UUID]
    unresolved: bool = False

    @property
    def relation_depth(self) -> int:
        return sum(claim.object_entity is not None for claim in self.claims)

    @classmethod
    def seed(cls, claim: GraphClaim) -> "_Path":
        vertices = {claim.subject_canonical_id}
        if claim.object_canonical_id is not None:
            vertices.add(claim.object_canonical_id)
        return cls((claim,), (False,), (), frozenset(vertices))

    def endpoint(self, at_left: bool) -> _Incident | None:
        index = 0 if at_left else -1
        claim = self.claims[index]
        at_subject = at_left != self.orientation[index]
        if not at_subject and claim.object_entity is None:
            return None
        return _Incident(claim, at_subject)

    def allows(self, endpoint: _Incident, other: _Incident) -> bool:
        return (
            other.opposite_id != other.canonical_id
            and other.opposite_id not in self.visited
            and (
                other.canonical_id == endpoint.canonical_id
                or other.canonical_id not in self.visited
            )
        )

    def add(self, other: _Incident, links: _Join, at_left: bool) -> "_Path":
        vertices = self.visited | {other.canonical_id}
        if other.opposite_id is not None:
            vertices |= {other.opposite_id}
        reverse = other.at_subject == at_left
        unresolved = self.unresolved or any(
            link.status is IdentityLinkStatus.UNRESOLVED for link in links
        )
        if at_left:
            return _Path(
                (other.claim, *self.claims),
                (reverse, *self.orientation),
                (links[::-1], *self.joins),
                vertices,
                unresolved,
            )
        return _Path(
            (*self.claims, other.claim),
            (*self.orientation, reverse),
            (*self.joins, links),
            vertices,
            unresolved,
        )


class _SearchLimitReached(Exception):
    def __init__(self, issue: GraphIssue) -> None:
        self.issue = issue


@dataclass
class _Search:
    limits: GraphLimits
    projection: Projection = field(repr=False)
    work_items: int = 0
    issues: set[GraphIssue] = field(default_factory=set)
    seen: set[tuple] = field(default_factory=set, repr=False)
    confirmed: list[CombinationCandidate] = field(default_factory=list, repr=False)
    potential: list[CombinationCandidate] = field(default_factory=list, repr=False)

    def charge(self) -> None:
        if self.work_items == self.limits.max_work_items:
            raise _SearchLimitReached(GraphIssue.WORK_LIMIT)
        self.work_items += 1

    def citation(self, claim: GraphClaim) -> bytes:
        return self.projection.citations[claim_key(claim)]

    def claim_binding(self, claim: GraphClaim) -> tuple[bytes, bytes, bytes]:
        bindings = self.projection.entity_bindings
        return (
            self.citation(claim),
            bindings[claim.subject.local_key],
            bindings[claim.object_entity.local_key] if claim.object_entity is not None else b"",
        )

    def is_distinct(self, claim: GraphClaim, claims: tuple[GraphClaim, ...]) -> bool:
        source = claim.source
        root = self.projection.roots[source.operation_id]
        citation = self.citation(claim)
        for other in claims:
            other_source = other.source
            if citation == self.citation(other) and not distinct_endpoints(
                claim, other, self.projection.exclusions
            ):
                return False
            if source.operation_id == other_source.operation_id:
                continue
            if (
                source.input_id == other_source.input_id
                or root == self.projection.roots[other_source.operation_id]
            ):
                return False
        return True

    def offer_path(self, path: _Path) -> None:
        bindings = tuple(map(self.claim_binding, path.claims))
        forward = tuple(zip(bindings, path.orientation, strict=True))
        backward = tuple(
            zip(reversed(bindings), (not flag for flag in reversed(path.orientation)), strict=True)
        )
        decisions = tuple(tuple(link.status.value for link in join) for join in path.joins)
        forward_key = (forward, decisions)
        backward_key = (backward, tuple(join[::-1] for join in reversed(decisions)))
        if backward_key < forward_key:
            claims, orientation, joins = (
                path.claims[::-1],
                tuple(not flag for flag in reversed(path.orientation)),
                tuple(join[::-1] for join in reversed(path.joins)),
            )
        else:
            claims, orientation, joins = path.claims, path.orientation, path.joins
        self.offer(
            (CandidateKind.CLAIM_PATH, min(forward_key, backward_key)),
            CandidateKind.CLAIM_PATH,
            claims,
            orientation,
            tuple(chain.from_iterable(joins)),
        )

    def offer(
        self,
        signature: tuple,
        kind: CandidateKind,
        claims: tuple[GraphClaim, ...],
        orientation: tuple[bool, ...],
        links: tuple[IdentityLink, ...] = (),
        current: CrossInputEntityReference | None = None,
    ) -> None:
        if signature in self.seen:
            return
        if len(self.seen) == self.limits.max_candidates:
            raise _SearchLimitReached(GraphIssue.CANDIDATE_LIMIT)
        self.seen.add(signature)
        potential = any(link.status is IdentityLinkStatus.UNRESOLVED for link in links)
        candidate = CombinationCandidate.model_construct(
            kind=kind,
            mode=CandidateMode.POTENTIAL if potential else CandidateMode.CONFIRMED,
            claims=claims,
            reversed_claims=orientation,
            identity_links=links,
            current_entity=current,
        )
        (self.potential if potential else self.confirmed).append(candidate)
