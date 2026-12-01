"""Bind model proposals to issued evidence and independently computed rule roots."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from itertools import product
from typing import Literal

from security_engine.core.models import (
    EntityEvidenceKind,
    IdentityLink,
    IdentityLinkStatus,
    LiteralValue,
)

from ._graph_models import GraphClaim
from ._graph_projection import (
    ClaimKey,
    LocalEntityKey,
    OriginalClaimKey,
    Projection,
    claim_key,
    original_claim_key,
)
from ._inference_models import (
    ClaimValidity,
    InferenceArgument,
    InferenceConclusion,
    InferenceNovelty,
    InferenceResult,
    RuleRegistry,
)
from ._inference_search import (
    Distinction,
    Interval,
    Term,
    WorkBudget,
    WorkLimit,
    arguments,
    consistent_identity_links,
    terms,
)
from ._semantic_context import Atom, Candidate, PromptContext, _competing_values, side
from ._semantic_models import (
    _BUSINESS_ATTRIBUTES,
    _REIDENTIFICATION_ROLES,
    SemanticAlternative,
    SemanticEvidence,
    SemanticFinding,
    SemanticIssue,
    SemanticMode,
    SemanticProposal,
    SemanticRejection,
    SemanticResponse,
)
from ._semantic_models import (
    SemanticRejectionReason as Reason,
)
from .rule_inference import DEFAULT_INFERENCE_REGISTRY

_REIDENTIFICATION = "possible_reidentification"
_BUSINESS = "possible_business_link"
_ACTOR_TYPES = {"person", "organization", "department"}
_BUSINESS_RULES = {
    ("operates", "scheduled_for"): "operating_schedule",
    ("responsible_for", "evaluation"): "responsible_evaluation",
}

type RuleGroup = Literal["confirmed", "potential", "rejected"]
type Counterpoint = tuple[SemanticEvidence, tuple[IdentityLink, ...]]


@dataclass(frozen=True, slots=True)
class _RuleMatch:
    group: RuleGroup
    index: int
    conclusion: InferenceConclusion
    roots: tuple[int, ...]


@dataclass(frozen=True, slots=True, repr=False)
class _Citations:
    evidence: tuple[SemanticEvidence, ...]
    related: tuple[SemanticEvidence, ...]
    depends_on_counter: bool

    @property
    def keys(self) -> frozenset[ClaimKey]:
        return frozenset(claim_key(item.claim) for item in self.evidence)

    @property
    def source_views(self) -> tuple[Literal["H", "C"], ...]:
        return tuple(sorted({side(item.claim.source.kind) for item in self.evidence}, reverse=True))


@dataclass(slots=True)
class _Accepted:
    finding: SemanticFinding
    supports: set[frozenset[OriginalClaimKey]]
    periods: set[tuple[Interval, ...]]

    @classmethod
    def from_claims(cls, finding: SemanticFinding, claims: tuple[GraphClaim, ...]) -> "_Accepted":
        return cls(finding, {frozenset(map(original_claim_key, claims))}, {_periods(finding)})

    def add(self, other: "_Accepted") -> None:
        representative = _witness(self.finding)
        alternatives = list(self.finding.alternatives)
        for witness in (_witness(other.finding), *other.finding.alternatives):
            if witness != representative and witness not in alternatives:
                alternatives.append(witness)
        self.finding = self.finding.model_copy(update={"alternatives": tuple(alternatives)})
        self.supports.update(other.supports)
        self.periods.update(other.periods)


@dataclass(slots=True)
class Verified:
    hypotheses: list[SemanticFinding]
    matches: list[SemanticFinding]
    counterevidence: list[SemanticFinding]
    rejected: list[SemanticRejection]


def verify_response(
    response: SemanticResponse,
    context: PromptContext,
    projection: Projection,
    rules: InferenceResult,
    registry: RuleRegistry,
    validity: dict[ClaimKey, ClaimValidity],
    budget: WorkBudget,
    issues: set[SemanticIssue],
) -> Verified:
    hypotheses: list[_Accepted] = []
    matches: list[_Accepted] = []
    counterevidence: list[_Accepted] = []
    rejected = []
    try:
        verifier = _Verifier(context, projection, rules, registry, validity, budget)
        for index, proposal in enumerate(response.proposals):
            budget.take()
            findings = verifier.check(proposal)
            if isinstance(findings, Reason):
                issues.add(SemanticIssue.PROPOSAL_REJECTED)
                rejected.append(SemanticRejection(proposal_index=index, reason=findings))
                continue
            for accepted in findings:
                if proposal.kind == "counterevidence":
                    destination = counterevidence
                elif accepted.finding.rule_group is not None:
                    destination = matches
                else:
                    issues.add(SemanticIssue.NOVELTY_UNVERIFIED)
                    destination = hypotheses
                verifier.merge(destination, accepted)
    except WorkLimit:
        issues.add(SemanticIssue.WORK_LIMIT)
    return Verified(
        [item.finding for item in hypotheses],
        [item.finding for item in matches],
        [item.finding for item in counterevidence],
        rejected,
    )


class _Verifier:
    def __init__(self, context, projection, rules, registry, validity, budget):
        self.context = context
        self.validity = validity
        self.budget = budget
        self.identity = _DirectIdentity(projection, budget)
        self.rules = _RuleProofs(rules, registry, self.identity, budget)
        self.equivalent_heads = {
            rule.head_predicate
            for rule in DEFAULT_INFERENCE_REGISTRY.rules
            if rule in registry.rules
        }

    def check(self, proposal: SemanticProposal) -> tuple[_Accepted, ...] | Reason:
        refs = self._resolve(proposal)
        if isinstance(refs, Reason):
            return refs
        candidate, selected_atoms, evidence = refs
        supported = tuple(item.claim for item in evidence if item.claim.eligible)
        proposed_terms = tuple(item.term for item in selected_atoms)
        cited_terms = tuple(term for claim in supported for term in terms(claim))
        if any(
            not any(self.identity.equal(term, item) for item in cited_terms)
            for term in proposed_terms
        ):
            return Reason.UNGROUNDED_ARGUMENT
        anchor = tuple(
            self.context.rows[ref].evidence.claim
            for ref in proposal.evidence
            if ref in candidate.support
        )
        related = tuple(self.context.rows[ref].evidence for ref in candidate.context)
        counter = proposal.kind == "counterevidence"
        depends_on_counter = not _crosses_views(anchor)
        if depends_on_counter and (
            not counter
            or not any(claim.source.kind is EntityEvidenceKind.CONFIRMED for claim in anchor)
            or not any(item.claim.source.kind is EntityEvidenceKind.PENDING for item in evidence)
        ):
            return Reason.NOT_CROSS_VIEW

        args = arguments(proposed_terms)
        cited = _Citations(evidence, related, depends_on_counter)
        if proposal.predicate in self.rules.heads:
            return self._match_rules(proposal, proposal.predicate, args, cited)

        pair = self._semantic_pair(proposal.predicate, selected_atoms, anchor, depends_on_counter)
        if isinstance(pair, Reason):
            return pair
        first, second, relation = pair
        equivalent = _BUSINESS_RULES.get((first.statement.predicate, second.statement.predicate))
        if proposal.predicate == _BUSINESS and equivalent in self.equivalent_heads:
            return self._match_rules(proposal, equivalent, args, cited)
        intervals = tuple(
            self.validity[key]
            for claim in (first, second)
            if (key := claim_key(claim)) in self.validity
        )
        window = _intersection(intervals)
        if window is not None and window[0] >= window[1]:
            return Reason.VALIDITY_CONFLICT
        opposing = self._counterpoints(related, (first, second), window, relation)
        if counter and not _cites_counterpoint(opposing, cited):
            return Reason.INSUFFICIENT_EVIDENCE
        finding = SemanticFinding.model_construct(
            predicate=proposal.predicate,
            arguments=args,
            evidence=evidence,
            novelty=InferenceNovelty.UNDETERMINED,
            mode=SemanticMode.POTENTIAL,
            source_views=cited.source_views,
            identity_links=relation,
            validity=intervals,
            related_evidence=tuple(item for item, _ in opposing),
            counterpoint_alignments=tuple(links for _, links in opposing),
        )
        return (_Accepted.from_claims(finding, (first, second)),)

    def _match_rules(
        self,
        proposal: SemanticProposal,
        head: str,
        args: tuple[InferenceArgument, ...],
        cited: _Citations,
    ) -> tuple[_Accepted, ...] | Reason:
        keys = cited.keys
        matched = self.rules.match(head, args, keys)
        if isinstance(matched, Reason):
            return matched
        consensus = []
        counter = proposal.kind == "counterevidence"
        for match in matched:
            for root in match.roots:
                needed = self.rules.claims(root)
                premises = tuple(
                    entry.claim
                    for entry in cited.evidence
                    if entry.claim.eligible and claim_key(entry.claim) in needed
                )
                intervals = self._intervals(premises)
                joins, distinctions = self.rules.identity_premises(root)
                opposing = self._counterpoints(
                    cited.related, premises, _intersection(intervals), joins, distinctions
                )
                if counter and not _cites_counterpoint(opposing, cited):
                    continue
                finding = SemanticFinding.model_construct(
                    predicate=head,
                    proposal_predicate=proposal.predicate if proposal.predicate != head else None,
                    arguments=match.conclusion.arguments,
                    evidence=cited.evidence,
                    novelty=match.conclusion.novelty,
                    mode=SemanticMode.POTENTIAL if counter else SemanticMode(match.group),
                    source_views=cited.source_views,
                    identity_links=joins,
                    validity=intervals,
                    related_evidence=tuple(item for item, _ in opposing),
                    counterpoint_alignments=tuple(links for _, links in opposing),
                    rule_group=match.group,
                    rule_index=match.index,
                    rule_roots=(root,),
                )
                consensus.append(_Accepted.from_claims(finding, premises))
        return tuple(consensus) if consensus else Reason.INSUFFICIENT_EVIDENCE

    def _intervals(self, claims: tuple[GraphClaim, ...]) -> tuple[ClaimValidity, ...]:
        return tuple(
            self.validity[key] for claim in claims if (key := claim_key(claim)) in self.validity
        )

    def _counterpoints(
        self,
        context: tuple[SemanticEvidence, ...],
        support: tuple[GraphClaim, ...],
        window: tuple[datetime, datetime] | None,
        joins: tuple[IdentityLink, ...],
        distinctions: tuple[Distinction, ...] = (),
    ) -> tuple[Counterpoint, ...]:
        opposing = []
        for evidence in context:
            if not self._within_window(evidence, window):
                continue
            for claim in support:
                links = self._counterpoint_links(claim, evidence.claim)
                if links is not None and self.identity.consistent((*joins, *links), distinctions):
                    opposing.append((evidence, links))
                    break
        return tuple(opposing)

    def _within_window(
        self, evidence: SemanticEvidence, window: tuple[datetime, datetime] | None
    ) -> bool:
        validity = self.validity.get(claim_key(evidence.claim))
        return (
            window is None
            or validity is None
            or max(window[0], validity.valid_from) < min(window[1], validity.valid_until)
        )

    def _counterpoint_links(
        self, anchor: GraphClaim, other: GraphClaim
    ) -> tuple[IdentityLink, ...] | None:
        if anchor.statement.predicate != other.statement.predicate:
            return None
        subject = self.identity.connect(anchor.subject, other.subject, unresolved=True)
        if subject is None:
            return None
        if _competing_values(anchor, other):
            return subject
        if not other.eligible:
            obj = self.identity.connect(terms(anchor)[1], terms(other)[1], unresolved=True)
            if obj is not None:
                return tuple(dict.fromkeys((*subject, *obj)))
        return None

    def _resolve(
        self, item: SemanticProposal
    ) -> tuple[Candidate, tuple[Atom, ...], tuple[SemanticEvidence, ...]] | Reason:
        candidate = self.context.candidates.get(item.candidate)
        if (
            candidate is None
            or any(ref not in self.context.rows for ref in item.evidence)
            or any(ref not in self.context.atoms for ref in item.arguments)
        ):
            return Reason.UNKNOWN_REFERENCE
        if len(set(item.evidence)) != len(item.evidence):
            return Reason.DUPLICATE_REFERENCE
        if any(ref not in candidate.rows for ref in item.evidence):
            return Reason.OUTSIDE_CANDIDATE
        available = {ref for row in candidate.rows for ref in self.context.rows[row].atoms}
        if any(ref not in available for ref in item.arguments):
            return Reason.OUTSIDE_CANDIDATE
        if item.predicate not in {_REIDENTIFICATION, _BUSINESS} | self.context.rule_heads:
            return Reason.UNSUPPORTED_PREDICATE
        return (
            candidate,
            tuple(self.context.atoms[ref] for ref in item.arguments),
            tuple(self.context.rows[ref].evidence for ref in sorted(item.evidence)),
        )

    def _semantic_pair(
        self,
        predicate: str,
        selected: tuple[Atom, ...],
        anchors: tuple[GraphClaim, ...],
        allow_history_only: bool,
    ) -> tuple[GraphClaim, GraphClaim, tuple[IdentityLink, ...]] | Reason:
        if predicate == _REIDENTIFICATION:
            if len(selected) != 2 or selected[0].kind != "person":
                return Reason.UNSUPPORTED_ARGUMENTS
            actor, fact = selected
            target = None
        else:
            if len(selected) != 3 or selected[0].kind not in _ACTOR_TYPES:
                return Reason.UNSUPPORTED_ARGUMENTS
            actor, target, fact = selected
            if target.side is None:
                return Reason.UNSUPPORTED_ARGUMENTS
        if fact.side is not None and not (
            predicate == _REIDENTIFICATION and fact.kind == "identifier"
        ):
            return Reason.UNSUPPORTED_ARGUMENTS
        if (
            predicate == _REIDENTIFICATION
            and fact.side is None
            and fact.kind not in {"integer", "string"}
        ):
            return Reason.UNSUPPORTED_ARGUMENTS

        excluded = False
        for role, attribute in product(anchors, repeat=2):
            self.budget.take()
            if role.object_entity is None or not (
                allow_history_only or _crosses_views((role, attribute))
            ):
                continue
            if predicate == _REIDENTIFICATION:
                if (
                    role.statement.predicate not in _REIDENTIFICATION_ROLES
                    or attribute.statement.predicate != "identifier"
                ):
                    continue
            elif attribute.statement.predicate not in _BUSINESS_ATTRIBUTES.get(
                role.statement.predicate, ()
            ):
                continue
            if not self.identity.equal(actor.term, role.subject) or not self.identity.equal(
                fact.term, terms(attribute)[1]
            ):
                continue
            if target is not None and not self.identity.equal(target.term, role.object_entity):
                if not self.identity.equal(target.term, attribute.subject):
                    continue
            if self.identity.equal(role.subject, role.object_entity):
                continue
            connection = self.identity.connect(
                role.object_entity, attribute.subject, unresolved=True
            )
            if connection is not None:
                return role, attribute, connection
            excluded |= self.identity.excluded(
                role.object_entity.local_key, attribute.subject.local_key
            )
        return Reason.NO_MATCH if excluded else Reason.INSUFFICIENT_EVIDENCE

    def merge(self, group: list[_Accepted], accepted: _Accepted) -> None:
        new = accepted.finding
        matching = []
        for index, existing in enumerate(group):
            self.budget.take()
            old = existing.finding
            if (old.predicate, old.rule_group, old.rule_index) != (
                new.predicate,
                new.rule_group,
                new.rule_index,
            ) or not self.identity.align(old.arguments, new.arguments):
                continue
            if existing.periods.isdisjoint(accepted.periods) and existing.supports.isdisjoint(
                accepted.supports
            ):
                continue
            if all(
                self.identity.align(group[prior].finding.arguments, old.arguments)
                for prior in matching
            ):
                matching.append(index)
        if not matching:
            group.append(accepted)
            return
        self.budget.take(
            1 + sum(1 + len(group[index].finding.alternatives) for index in matching[1:])
        )
        primary = group[matching[0]]
        primary.add(accepted)
        for index in reversed(matching[1:]):
            primary.add(group.pop(index))


def _witness(item: SemanticFinding) -> SemanticAlternative:
    return SemanticAlternative.model_construct(
        evidence=item.evidence,
        related_evidence=item.related_evidence,
        identity_links=item.identity_links,
        counterpoint_alignments=item.counterpoint_alignments,
        validity=item.validity,
        rule_roots=item.rule_roots,
        proposal_predicate=item.proposal_predicate,
    )


def _periods(item: SemanticFinding) -> tuple[Interval, ...]:
    return tuple((period.valid_from, period.valid_until) for period in item.validity)


def _intersection(intervals: tuple[ClaimValidity, ...]) -> tuple[datetime, datetime] | None:
    if not intervals:
        return None
    return max(item.valid_from for item in intervals), min(item.valid_until for item in intervals)


def _crosses_views(claims: tuple[GraphClaim, ...]) -> bool:
    return any(claim.novel_current for claim in claims) and any(
        claim.source.kind is EntityEvidenceKind.CONFIRMED for claim in claims
    )


def _cites_counterpoint(
    items: tuple[Counterpoint, ...],
    cited: _Citations,
) -> bool:
    keys = cited.keys
    acceptable = {claim_key(item.claim) for item, _ in items}
    supplied = {claim_key(item.claim) for item in cited.related} & keys
    if not supplied or not supplied <= acceptable:
        return False
    return not cited.depends_on_counter or any(
        claim_key(item.claim) in supplied and item.claim.source.kind is EntityEvidenceKind.PENDING
        for item, _ in items
    )


class _DirectIdentity:
    def __init__(self, projection: Projection, budget: WorkBudget) -> None:
        view = projection.combined
        assert view is not None
        budget.take(len(view.entities) + len(view.links))
        self.budget = budget
        self.ids = {item.reference.local_key: item.canonical_id for item in view.entities}
        self.origins = defaultdict(set)
        for ref, entity_id in self.ids.items():
            self.origins[entity_id].add(ref[:-1])
        self.links = {
            frozenset((item.left.local_key, item.right.local_key)): item for item in view.links
        }
        self.exclusions = projection.exclusions

    def excluded(self, left: LocalEntityKey, right: LocalEntityKey) -> bool:
        return frozenset((self.ids[left], self.ids[right])) in self.exclusions

    def consistent(
        self, links: tuple[IdentityLink, ...], distinctions: tuple[Distinction, ...]
    ) -> bool:
        return consistent_identity_links(
            links, distinctions, self.ids, self.origins, self.exclusions, self.budget
        )

    def connect(
        self, left: Term, right: Term, *, unresolved: bool = False
    ) -> tuple[IdentityLink, ...] | None:
        self.budget.take()
        if left == right:
            return ()
        if isinstance(left, LiteralValue) or isinstance(right, LiteralValue):
            return None
        if left.local_key == right.local_key:
            return ()
        if self.excluded(left.local_key, right.local_key):
            return None
        link = self.links.get(frozenset((left.local_key, right.local_key)))
        if link is not None and (
            link.status is IdentityLinkStatus.MATCH
            or (unresolved and link.status is IdentityLinkStatus.UNRESOLVED)
        ):
            return (link,)
        return None

    def equal(self, left: Term, right: Term) -> bool:
        return self.connect(left, right) is not None

    def align(
        self, left: tuple[InferenceArgument, ...], right: tuple[InferenceArgument, ...]
    ) -> bool:
        return len(left) == len(right) and all(
            a.alias == b.alias and self.equal(a.entity or a.literal, b.entity or b.literal)
            for a, b in zip(left, right, strict=True)
        )


class _RuleProofs:
    def __init__(self, result: InferenceResult, registry: RuleRegistry, identity, budget):
        self.identity = identity
        self.budget = budget
        self.nodes = result.proof.nodes
        self.heads = {rule.head_predicate for rule in registry.rules}
        self.rules = {(rule.rule_id, rule.version) for rule in registry.rules}
        self._roots: dict[int, frozenset[ClaimKey]] = {}
        self._by_head: dict[tuple[str, int], list[tuple[RuleGroup, int, InferenceConclusion]]] = (
            defaultdict(list)
        )
        for group, conclusions in (
            ("confirmed", result.confirmed),
            ("potential", result.potential),
            ("rejected", result.rejected),
        ):
            budget.take(len(conclusions))
            for index, item in enumerate(conclusions):
                if item.predicate in self.heads:
                    self._by_head[item.predicate, len(item.arguments)].append((group, index, item))

    def match(self, predicate, args, cited: frozenset[ClaimKey]) -> tuple[_RuleMatch, ...] | Reason:
        matching = []
        aligned = False
        for group, index, item in self._by_head.get((predicate, len(args)), ()):
            self.budget.take()
            if not self.identity.align(item.arguments, args):
                continue
            aligned = True
            roots = tuple(root for root in item.proof_roots if self._witness(root, args, cited))
            if roots:
                matching.append(_RuleMatch(group, index, item, roots))
        if matching:
            return tuple(matching)
        return Reason.RULE_EVIDENCE_MISMATCH if aligned else Reason.RULE_NOT_REPRODUCED

    def _witness(self, root: int, args, cited: frozenset[ClaimKey]) -> bool:
        node = self.nodes[root]
        if (node.rule_id, node.rule_version) not in self.rules or not self.identity.align(
            node.arguments, args
        ):
            return False
        needed = self.claims(root)
        return bool(needed) and needed <= cited

    def claims(self, root: int) -> frozenset[ClaimKey]:
        if root not in self._roots:
            self.budget.take()
            node = self.nodes[root]
            self._roots[root] = (
                frozenset((claim_key(node.claim),))
                if node.claim is not None
                else frozenset().union(*(self.claims(child) for child in node.children))
            )
        return self._roots[root]

    def identity_premises(
        self, root: int
    ) -> tuple[tuple[IdentityLink, ...], tuple[Distinction, ...]]:
        node = self.nodes[root]
        self.budget.take(len(node.children))
        links = tuple(
            proof.identity_link
            for child in node.children
            if (proof := self.nodes[child]).identity_link is not None
            and proof.identity_role == "premise"
        )
        return links, node.distinct_entities
