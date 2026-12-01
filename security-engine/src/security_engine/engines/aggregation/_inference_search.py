"""Bounded single-stratum Horn joins against one independent evidence view."""

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import date, datetime
from enum import Enum
from itertools import chain, combinations
from uuid import UUID

from security_engine.core.models import (
    CrossInputEntityReference,
    EntityEvidenceKind,
    IdentityLink,
    IdentityLinkStatus,
    LiteralValue,
    MentionEvidenceReference,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
)

from ._graph_models import GraphClaim, GraphView
from ._graph_projection import (
    CanonicalPair,
    ClaimKey,
    EntityNames,
    LocalEntityKey,
    claim_key,
    original_claim_key,
)
from ._inference_models import (
    ClaimValidity,
    InferenceArgument,
    InferenceIssue,
    InferenceLimits,
    InferenceRule,
    LiteralConstraint,
    RuleAtom,
    RuleVariable,
)

type Term = CrossInputEntityReference | LiteralValue
type Interval = tuple[datetime, datetime]
type Pair = frozenset[LocalEntityKey]
type Distinction = tuple[CrossInputEntityReference, CrossInputEntityReference]
type ArgumentKey = tuple[UUID, str | None] | LiteralValue
type FactKey = tuple[str, tuple[ArgumentKey, ...], Interval | None]


class WorkLimit(Exception):
    pass


@dataclass(slots=True)
class WorkBudget:
    maximum: int
    used: int = 0

    def take(self, count: int = 1) -> None:
        if count > self.maximum - self.used:
            self.used = self.maximum
            raise WorkLimit
        self.used += count


def consistent_identity_links(
    links: tuple[IdentityLink, ...],
    distinctions: tuple[Distinction, ...],
    ids: dict[LocalEntityKey, UUID],
    origins: dict[UUID, set[tuple]],
    exclusions: dict[CanonicalPair, IdentityLink],
    budget: WorkBudget,
) -> bool:
    # Equality hypotheses apply only to this witness and leave original links intact.
    connected: dict[UUID, set[UUID]] = {}
    for link in links:
        left, right = ids[link.left.local_key], ids[link.right.local_key]
        if left == right or right in connected.get(left, ()):
            continue
        merged = connected.get(left, {left}) | connected.get(right, {right})
        for first, second in combinations(merged, 2):
            if frozenset((first, second)) in exclusions:
                return False
            left_origins, right_origins = origins[first], origins[second]
            budget.take(min(len(left_origins), len(right_origins)))
            if not left_origins.isdisjoint(right_origins):
                return False
        for canonical_id in merged:
            connected[canonical_id] = merged
    for first, second in distinctions:
        left, right = ids[first.local_key], ids[second.local_key]
        if right in connected.get(left, {left}):
            return False
    return True


class Mode(Enum):
    CONFIRMED = 0
    POTENTIAL = 1
    REJECTED = 2


@dataclass(frozen=True, slots=True)
class Application:
    predicate: str
    arguments: tuple[InferenceArgument, ...]
    rule_id: str
    rule_version: str
    claims: tuple[GraphClaim, ...]
    links: tuple[IdentityLink, ...] = ()
    mention: MentionEvidenceReference | None = None
    validity: tuple[ClaimValidity, ...] = ()
    interval: Interval | None = None
    mode: Mode = Mode.CONFIRMED
    issues: frozenset[InferenceIssue] = frozenset()
    blockers: tuple[GraphClaim, ...] = ()
    refutation_links: tuple[IdentityLink, ...] = ()
    distinctions: tuple[Distinction, ...] = ()
    distinction_links: tuple[IdentityLink, ...] = ()
    current_contribution: bool = False

    @property
    def witnesses(self) -> tuple[str, frozenset[ClaimKey], frozenset[IdentityLink], UUID | None]:
        return (
            self.rule_id,
            frozenset(claim_key(claim) for claim in (*self.claims, *self.blockers)),
            frozenset((*self.links, *self.distinction_links, *self.refutation_links)),
            self.mention.mention_id if self.mention is not None else None,
        )

    @property
    def crosses_inputs(self) -> bool:
        sides = {claim.source.kind for claim in self.claims}
        for link in self.links:
            sides.update((link.left.kind, link.right.kind))
        if self.mention is not None:
            sides.add(self.mention.entity.kind)
        return len(sides) == 2

    @property
    def uses_both(self) -> bool:
        return self.crosses_inputs and self.current_contribution


@dataclass(slots=True)
class Alternatives:
    examples: list[Application] = field(default_factory=list)
    uses_both: bool = False


@dataclass(slots=True)
class SearchResults:
    groups: dict[Mode, dict[FactKey, Alternatives]] = field(
        default_factory=lambda: {mode: {} for mode in Mode}
    )
    issues: set[InferenceIssue] = field(default_factory=set)

    def add(self, key: FactKey, application: Application, limits: InferenceLimits) -> None:
        self.issues.update(application.issues)
        selected = self.groups[application.mode]
        if key not in selected:
            if len(selected) >= limits.max_conclusions:
                self.issues.add(InferenceIssue.CONCLUSION_LIMIT)
                return
            selected[key] = Alternatives()
        alternatives = selected[key]
        alternatives.uses_both |= application.uses_both
        for previous in alternatives.examples:
            if previous.witnesses == application.witnesses:
                return
        if len(alternatives.examples) >= limits.max_proofs_per_conclusion:
            self.issues.add(InferenceIssue.PROOF_LIMIT)
            # Retain a combined witness if the first proofs came from one side only.
            if (
                application.uses_both and not any(item.uses_both for item in alternatives.examples)
            ) or (
                application.crosses_inputs
                and not any(item.crosses_inputs for item in alternatives.examples)
            ):
                alternatives.examples[-1] = application
            return
        alternatives.examples.append(application)


def arguments(terms: tuple[Term, ...]) -> tuple[InferenceArgument, ...]:
    return tuple(
        InferenceArgument(literal=term)
        if isinstance(term, LiteralValue)
        else InferenceArgument(entity=term)
        for term in terms
    )


def terms(claim: GraphClaim) -> tuple[Term, Term]:
    if claim.object_entity is not None:
        return claim.subject, claim.object_entity
    literal = claim.statement.object
    assert isinstance(literal, LiteralValue)
    return claim.subject, literal


class ViewIndex:
    def __init__(
        self,
        view: GraphView,
        names: dict[LocalEntityKey, EntityNames],
        exclusions: dict[CanonicalPair, IdentityLink],
        times: dict[ClaimKey, ClaimValidity],
        budget: WorkBudget,
        *,
        assessed_at: datetime | None = None,
        observed_since: datetime | None = None,
    ) -> None:
        self.view = view
        self.names = names
        self.exclusions = exclusions
        self.times = times
        self.budget = budget
        self.assessed_at = assessed_at
        self.observed_since = observed_since
        self.types = {}
        self.ids = {}
        self.group_origins = defaultdict(set)
        self.historical_names = defaultdict(set)
        self.links: dict[Pair, IdentityLink] = {}
        self.neighbors: dict[LocalEntityKey, list[CrossInputEntityReference]] = defaultdict(list)
        self.positives: dict[str, list[GraphClaim]] = defaultdict(list)
        self.negatives: dict[str, dict[UUID, list[GraphClaim]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self.by_position: dict[tuple[str, int, UUID | LiteralValue], list[GraphClaim]] = (
            defaultdict(list)
        )
        budget.take(len(view.entities) + len(view.links) + len(view.claims))
        for entity in view.entities:
            key = entity.reference.local_key
            self.ids[key] = entity.canonical_id
            self.types[key] = entity.entity.entity_type
            self.group_origins[entity.canonical_id].add(key[:-1])
            if entity.reference.kind is EntityEvidenceKind.CONFIRMED:
                observed = names.get(key, ())
                budget.take(len(observed))
                self.historical_names[entity.canonical_id].update(name for name, _ in observed)
        for link in view.links:
            left, right = link.left.local_key, link.right.local_key
            if self.excluded(left, right):
                continue
            self.links[frozenset((left, right))] = link
            self.neighbors[left].append(link.right)
            self.neighbors[right].append(link.left)
        for claim in view.claims:
            statement = claim.statement
            predicate = statement.predicate
            if claim.eligible:
                self.positives[predicate].append(claim)
                for role, term in enumerate(terms(claim)):
                    key = term if isinstance(term, LiteralValue) else self.ids[term.local_key]
                    self.by_position[predicate, role, key].append(claim)
            elif (
                statement.origin is StatementOrigin.EXTRACTED
                and statement.polarity is StatementPolarity.NEGATIVE
                and not statement.is_hypothetical
            ):
                self.negatives[predicate][self.ids[claim.subject.local_key]].append(claim)

    def excluded(self, left: LocalEntityKey, right: LocalEntityKey) -> bool:
        return frozenset((self.ids[left], self.ids[right])) in self.exclusions

    def connect(self, left: Term, right: Term) -> tuple[IdentityLink, ...] | None:
        self.budget.take()
        if isinstance(left, LiteralValue) or isinstance(right, LiteralValue):
            return () if left == right else None
        if left.local_key == right.local_key:
            return ()
        link = self.links.get(frozenset((left.local_key, right.local_key)))
        return (link,) if link is not None else None

    def join_keys(self, term: Term) -> tuple[UUID | LiteralValue, ...]:
        if isinstance(term, LiteralValue):
            return (term,)
        key = term.local_key
        related = self.neighbors.get(key, ())
        self.budget.take(len(related))
        return tuple(dict.fromkeys((self.ids[key], *(self.ids[ref.local_key] for ref in related))))

    def align(
        self, left: tuple[InferenceArgument, ...], right: tuple[InferenceArgument, ...]
    ) -> tuple[IdentityLink, ...] | None:
        links = []
        for first, second in zip(left, right, strict=True):
            if first.literal is not None or second.literal is not None:
                if first.literal != second.literal:
                    return None
                continue
            if first.alias != second.alias:
                return None
            a, b = first.entity.local_key, second.entity.local_key
            if a == b:
                continue
            link = self.links.get(frozenset((a, b)))
            if link is None or link.status is not IdentityLinkStatus.MATCH:
                return None
            links.append(link)
        return tuple(dict.fromkeys(links))

    def consistent(
        self, links: tuple[IdentityLink, ...], distinctions: tuple[Distinction, ...]
    ) -> bool:
        return consistent_identity_links(
            links, distinctions, self.ids, self.group_origins, self.exclusions, self.budget
        )

    def distinct_support(self, pair: Distinction) -> tuple[IdentityLink, ...] | None:
        first, second = pair
        if first.local_key[:-1] == second.local_key[:-1]:
            return ()
        canonical = self.ids[first.local_key]
        excluded = self.exclusions.get(frozenset((canonical, self.ids[second.local_key])))
        if excluded is None:
            return None
        left, right = excluded.left, excluded.right
        if self.ids[left.local_key] != canonical:
            left, right = right, left
        start, end = self.connect(first, left), self.connect(second, right)
        if start is None or end is None:
            return None
        if any(link.status is not IdentityLinkStatus.MATCH for link in (*start, *end)):
            return None
        return (*start, excluded, *end)

    def novel_contribution(self, application: Application) -> bool:
        if any(claim.novel_current for claim in application.claims):
            return True
        for link in application.links:
            if link.status is not IdentityLinkStatus.MATCH or link.left.kind is link.right.kind:
                continue
            ref = link.left if link.left.kind is EntityEvidenceKind.PENDING else link.right
            historical = self.historical_names[self.ids[ref.local_key]]
            for name, _ in self.names.get(ref.local_key, ()):
                self.budget.take()
                if name not in historical:
                    return True
        return False

    def matching(
        self, atom: RuleAtom, bindings: dict[str, tuple[Term, ...]]
    ) -> Iterator[GraphClaim]:
        options = []
        for role, variable in enumerate((atom.subject, atom.object)):
            if variable in bindings:
                keys = self.join_keys(bindings[variable][0])
                postings = [self.by_position.get((atom.predicate, role, key), ()) for key in keys]
                options.append(postings)
        if not options:
            return iter(self.positives.get(atom.predicate, ()))
        return chain.from_iterable(min(options, key=lambda groups: sum(map(len, groups))))

    def fact_key(self, application: Application) -> FactKey:
        key = []
        for argument in application.arguments:
            if argument.entity is not None:
                key.append((self.ids[argument.entity.local_key], argument.alias))
            else:
                assert argument.literal is not None
                key.append(argument.literal)
        return application.predicate, tuple(key), application.interval

    def named(self, ref: CrossInputEntityReference, alias: str) -> bool:
        return self.mention_for(ref, alias) is not None

    def mention_for(
        self, ref: CrossInputEntityReference, alias: str
    ) -> MentionEvidenceReference | None:
        for name, mention in self.names.get(ref.local_key, ()):
            self.budget.take()
            if name == alias:
                return mention
        return None

    def opposing(
        self,
        predicate: str,
        bindings: tuple[Term, ...],
        interval: Interval | None,
        assumptions: tuple[IdentityLink, ...] = (),
        distinctions: tuple[Distinction, ...] = (),
    ) -> tuple[Mode, tuple[GraphClaim, ...], tuple[IdentityLink, ...]]:
        if len(bindings) != 2 or predicate not in self.negatives:
            return Mode.CONFIRMED, (), ()
        mode = Mode.CONFIRMED
        possible: tuple[GraphClaim, tuple[IdentityLink, ...]] | None = None
        for key in self.join_keys(bindings[0]):
            for negative in self.negatives[predicate].get(key, ()):
                self.budget.take()
                negative_interval = _interval(self.times.get(claim_key(negative)))
                if (
                    self.observed_since is not None
                    and negative.source.kind is EntityEvidenceKind.CONFIRMED
                    and negative.source.observed_at <= self.observed_since
                ):
                    continue
                if (
                    self.assessed_at is not None
                    and negative_interval is not None
                    and not negative_interval[0] <= self.assessed_at < negative_interval[1]
                ):
                    continue
                if (
                    interval is not None
                    and negative_interval is not None
                    and not _overlaps(interval, negative_interval)
                ):
                    continue
                left, right = terms(negative)
                subject, obj = (self.connect(left, bindings[0]), self.connect(right, bindings[1]))
                if subject is None or obj is None:
                    continue
                relation = (*subject, *obj)
                if relation and not self.consistent((*assumptions, *relation), distinctions):
                    continue
                proven = (
                    negative.statement.certainty is StatementCertainty.CERTAIN
                    and (
                        _covers(negative_interval, interval)
                        or (self.assessed_at is not None and negative_interval is not None)
                    )
                    and all(link.status is IdentityLinkStatus.MATCH for link in relation)
                )
                # One decisive witness is sufficient to reject this proof.
                if proven:
                    return Mode.REJECTED, (negative,), tuple(dict.fromkeys(relation))
                if possible is None:
                    possible = negative, tuple(dict.fromkeys(relation))
        if possible is not None:
            return Mode.POTENTIAL, (possible[0],), possible[1]
        return mode, (), ()

    def check(self, application: Application, *, require_validity: bool = False) -> Application:
        validity = tuple(
            self.times[claim_key(c)] for c in application.claims if claim_key(c) in self.times
        )
        issues = set(application.issues)
        all_known = len(validity) == len(application.claims)
        interval = None
        envelope = None
        mode = application.mode
        if validity:
            start = max(item.valid_from for item in validity)
            end = min(item.valid_until for item in validity)
            if start >= end:
                return replace(
                    application,
                    mode=Mode.REJECTED,
                    issues=frozenset({*issues, InferenceIssue.VALIDITY_CONFLICT}),
                    validity=validity,
                )
            envelope = (start, end)
            if all_known:
                interval = envelope
        if require_validity and not all_known:
            issues.add(InferenceIssue.VALIDITY_UNKNOWN)
            mode = Mode.POTENTIAL
        blockers, links = [], []
        head_terms = tuple(
            arg.entity if arg.entity is not None else arg.literal for arg in application.arguments
        )
        opposing = [(claim.statement.predicate, terms(claim)) for claim in application.claims]
        assert all(term is not None for term in head_terms)
        opposing.append((application.predicate, head_terms))
        for predicate, original in opposing:
            counter_mode, counter_claims, counter_links = self.opposing(
                predicate, original, envelope, application.links, application.distinctions
            )
            mode = Mode(max(mode.value, counter_mode.value))
            blockers.extend(counter_claims)
            links.extend(counter_links)
        if blockers:
            issues.add(InferenceIssue.CONFLICTING_CLAIMS)
            validity += tuple(
                self.times[claim_key(claim)] for claim in blockers if claim_key(claim) in self.times
            )
        return replace(
            application,
            mode=mode,
            validity=tuple(dict.fromkeys(validity)),
            interval=interval,
            issues=frozenset(issues),
            refutation_links=tuple(dict.fromkeys(links)),
            blockers=tuple(dict.fromkeys(blockers)),
            current_contribution=self.novel_contribution(application),
        )


def _interval(item: ClaimValidity | None) -> Interval | None:
    return (item.valid_from, item.valid_until) if item is not None else None


def _overlaps(left: Interval, right: Interval) -> bool:
    return max(left[0], right[0]) < min(left[1], right[1])


def _covers(available: Interval | None, wanted: Interval | None) -> bool:
    if available is None or wanted is None:
        return available == wanted
    return available[0] <= wanted[0] and wanted[1] <= available[1]


def _conforms(term: Term, variable: RuleVariable, index: ViewIndex) -> bool:
    if not isinstance(term, LiteralValue):
        return index.types[term.local_key] in variable.entity_types
    if term.datatype not in variable.literal_types:
        return False
    if not isinstance(term.value, str):
        return True
    if variable.literal_constraint is LiteralConstraint.NONBLANK:
        return bool(term.value.strip())
    if variable.literal_constraint is LiteralConstraint.ISO_DATE:
        try:
            return date.fromisoformat(term.value).isoformat() == term.value
        except ValueError:
            return False
    return True


@dataclass(slots=True)
class Binding:
    variables: dict[str, tuple[Term, ...]] = field(default_factory=dict)
    claims: tuple[GraphClaim, ...] = ()
    links: tuple[IdentityLink, ...] = ()
    unresolved: dict[str, IdentityLink] = field(default_factory=dict)

    def extend(
        self,
        atom: RuleAtom,
        claim: GraphClaim,
        definitions: dict[str, RuleVariable],
        index: ViewIndex,
        limits: InferenceLimits,
        output: SearchResults,
    ) -> "Binding | None":
        source, statement_id = original_claim_key(claim)
        for earlier in self.claims:
            earlier_source, earlier_statement = original_claim_key(earlier)
            if earlier_source == source and (
                earlier_statement == statement_id
                or earlier.source.operation_id != claim.source.operation_id
            ):
                return None
        variables = self.variables.copy()
        links = list(self.links)
        unresolved = self.unresolved.copy()
        for variable, term in zip((atom.subject, atom.object), terms(claim), strict=True):
            if not _conforms(term, definitions[variable], index):
                return None
            earlier = variables.get(variable, ())
            for previous in earlier:
                matched = index.connect(previous, term)
                if matched is None:
                    return None
                for link in matched:
                    if link.status is IdentityLinkStatus.UNRESOLVED:
                        if variable in unresolved and unresolved[variable] != link:
                            output.issues.add(InferenceIssue.IDENTITY_LIMIT)
                            return None
                        unresolved[variable] = link
                links.extend(matched)
            variables[variable] = (*earlier, term)
        if len(set(unresolved.values())) > limits.max_unresolved_joins:
            output.issues.add(InferenceIssue.IDENTITY_LIMIT)
            return None
        return Binding(variables, (*self.claims, claim), tuple(dict.fromkeys(links)), unresolved)


def _ordered_body(rule: InferenceRule, index: ViewIndex) -> list[RuleAtom]:
    remaining = list(rule.body)
    bound = set()
    ordered = []
    while remaining:
        selected = min(
            remaining,
            key=lambda atom: (
                bool(bound) and not {atom.subject, atom.object} & bound,
                len(index.positives.get(atom.predicate, ())),
            ),
        )
        remaining.remove(selected)
        ordered.append(selected)
        bound.update((selected.subject, selected.object))
    return ordered


def derive_rules(
    index: ViewIndex,
    output: SearchResults,
    rules: tuple[InferenceRule, ...],
    limits: InferenceLimits,
) -> None:
    for rule in rules:
        index.budget.take()
        ordered = _ordered_body(rule, index)
        if any(not index.positives.get(atom.predicate) for atom in ordered):
            continue
        definitions = {variable.name: variable for variable in rule.variables}
        for binding in _bindings(index, output, limits, definitions, ordered, Binding()):
            distinctions = _distinctions(rule, binding)
            if not index.consistent(binding.links, distinctions):
                if binding.unresolved:
                    output.issues.add(InferenceIssue.IDENTITY_INCONSISTENT)
                continue
            distinction_links = []
            issues = set()
            for pair in distinctions:
                support = index.distinct_support(pair)
                if support is None:
                    issues.add(InferenceIssue.DISTINCTNESS_UNVERIFIED)
                    support = index.connect(*pair) or ()
                distinction_links.extend(support)
            if binding.unresolved:
                issues.add(InferenceIssue.IDENTITY_UNRESOLVED)
            application = Application(
                predicate=rule.head_predicate,
                arguments=arguments(
                    tuple(binding.variables[var][0] for var in rule.head_arguments)
                ),
                rule_id=rule.rule_id,
                rule_version=rule.version,
                claims=binding.claims,
                links=binding.links,
                distinctions=distinctions,
                distinction_links=tuple(dict.fromkeys(distinction_links)),
                mode=Mode.POTENTIAL if issues else Mode.CONFIRMED,
                issues=frozenset(issues),
            )
            checked = index.check(application, require_validity=rule.require_known_validity)
            output.add(index.fact_key(checked), checked, limits)


def _bindings(
    index: ViewIndex,
    output: SearchResults,
    limits: InferenceLimits,
    definitions: dict[str, RuleVariable],
    remaining: list[RuleAtom],
    partial: Binding,
) -> Iterator[Binding]:
    if not remaining:
        yield partial
        return
    atom, *tail = remaining
    for claim in index.matching(atom, partial.variables):
        index.budget.take()
        extended = partial.extend(atom, claim, definitions, index, limits, output)
        if extended is not None:
            yield from _bindings(index, output, limits, definitions, tail, extended)


def _distinctions(rule: InferenceRule, binding: Binding) -> tuple[Distinction, ...]:
    pairs = []
    for left, right in rule.distinct_entities:
        first = binding.variables[left][0]
        second = binding.variables[right][0]
        assert isinstance(first, CrossInputEntityReference)
        assert isinstance(second, CrossInputEntityReference)
        pairs.append((first, second))
    return tuple(pairs)


def derive_attributions(
    index: ViewIndex,
    output: SearchResults,
    limits: InferenceLimits,
    *,
    cross_side_only: bool,
) -> None:
    for claim in chain.from_iterable(index.positives.values()):
        index.budget.take()
        endpoints = terms(claim)
        for position, endpoint in enumerate(endpoints):
            if isinstance(endpoint, LiteralValue):
                continue
            if endpoint.local_key not in index.neighbors:
                continue
            for alias_ref in index.neighbors[endpoint.local_key]:
                index.budget.take()
                if cross_side_only and alias_ref.kind is endpoint.kind:
                    continue
                linked = index.connect(endpoint, alias_ref)
                assert linked
                unresolved = linked[0].status is IdentityLinkStatus.UNRESOLVED
                for name, mention in index.names.get(alias_ref.local_key, ()):
                    index.budget.take()
                    if index.named(endpoint, name):
                        continue
                    if unresolved and limits.max_unresolved_joins == 0:
                        output.issues.add(InferenceIssue.IDENTITY_LIMIT)
                        continue
                    result_args = list(arguments(endpoints))
                    result_args[position] = InferenceArgument(entity=alias_ref, alias=name)
                    application = Application(
                        predicate=claim.statement.predicate,
                        arguments=tuple(result_args),
                        rule_id="verified_reattribution",
                        rule_version="1",
                        claims=(claim,),
                        links=linked,
                        mention=mention,
                        mode=Mode.POTENTIAL if unresolved else Mode.CONFIRMED,
                        issues=(
                            frozenset({InferenceIssue.IDENTITY_UNRESOLVED})
                            if unresolved
                            else frozenset()
                        ),
                    )
                    checked = index.check(application)
                    output.add(index.fact_key(checked), checked, limits)
