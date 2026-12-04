"""Replay only proof families admitted by the issuing hybrid engine."""

from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from json import dumps
from typing import Literal
from uuid import UUID

from security_engine.core.models import (
    CrossInputEntityReference,
    EntityEvidenceKind,
    IdentityAuthoritySnapshot,
    IdentityLink,
    IdentityLinkStatus,
    IdentityReason,
    MentionEvidenceReference,
    VerifiedIdentifier,
)

from .._graph_models import GraphClaim, GraphView
from .._graph_projection import Projection, claim_key, original_claim_key
from .._inference_models import (
    ClaimValidity,
    InferenceArgument,
    InferenceConclusion,
    InferenceLimits,
    InferenceRule,
    ProofNode,
    RuleAtom,
    RuleRegistry,
)
from .._inference_search import (
    Application,
    Binding,
    Mode,
    SearchResults,
    ViewIndex,
    WorkBudget,
    _distinctions,
    _ordered_body,
    arguments,
    terms,
)
from .._semantic_models import HybridInferenceResult
from ..rule_inference import _validity
from .models import (
    CombinationOutputReference,
    InferenceNovelty,
    InferenceVerification,
    MandatoryCheck,
    ProofRuleReference,
    recipient_join_key,
)

type View = Literal["H", "P", "U"]
type Charge = Callable[[int], None]
type Issue = Callable[[MandatoryCheck, str], None]
type ArgumentKey = tuple[tuple[object, ...] | str, ...]
type HeadKey = tuple[str, ArgumentKey]


@dataclass(frozen=True, slots=True)
class JoinKey:
    means: str
    assertions: tuple[UUID, ...]
    right_means: str | None = None


@dataclass(frozen=True, slots=True)
class JoinRequirement:
    left: CrossInputEntityReference
    right: CrossInputEntityReference
    options: tuple[JoinKey, ...]


@dataclass(frozen=True, slots=True, repr=False)
class ProofWitness:
    view: View
    root: int
    proof: ProofRuleReference | None
    predicate: str
    arguments: tuple[InferenceArgument, ...]
    original_novelty: InferenceNovelty
    claims: tuple[GraphClaim, ...]
    links: tuple[IdentityLink, ...]
    refutations: tuple[GraphClaim, ...]
    interval: tuple[datetime, datetime] | None
    validity: tuple[ClaimValidity, ...]
    inference: InferenceVerification
    output: CombinationOutputReference
    family: HeadKey
    alignments: tuple[IdentityLink, ...]
    join_keys: tuple[JoinRequirement, ...]
    distinction_links: tuple[IdentityLink, ...] = ()
    refutation_links: tuple[IdentityLink, ...] = ()
    comparison_only: bool = False
    comparison_families: frozenset[HeadKey] = frozenset()
    head_identity_keys: tuple[tuple[CrossInputEntityReference, frozenset[str]], ...] = ()


@dataclass(frozen=True, slots=True)
class _Family:
    root: ProofNode
    conclusion: InferenceConclusion
    inference: InferenceVerification
    alignment: tuple[int, ...]
    comparison_only: bool = False
    comparison_families: frozenset[HeadKey] = frozenset()


class _ReplayBudget(WorkBudget):
    def __init__(self, charge: Charge) -> None:
        super().__init__(0)
        self.charge = charge

    def take(self, count: int = 1) -> None:
        self.charge(count)


def _argument_key(args: tuple[InferenceArgument, ...]) -> ArgumentKey:
    return tuple(
        (
            arg.entity.scope,
            arg.entity.input_id,
            arg.entity.analysis_id,
            arg.entity.entity_id,
            arg.alias,
        )
        if arg.entity is not None
        else arg.literal.model_dump_json()
        for arg in args
    )


def _families(result: HybridInferenceResult, view: View, charge: Charge) -> Iterator[_Family]:
    rules = result.rules
    sources = {
        "H": ((rules.history, InferenceVerification.CONFIRMED),),
        "P": ((rules.current, InferenceVerification.CONFIRMED),),
        "U": (
            (rules.confirmed, InferenceVerification.CONFIRMED),
            (rules.potential, InferenceVerification.POTENTIAL),
            (rules.rejected, InferenceVerification.REJECTED),
        ),
    }[view]
    nodes = rules.proof.nodes
    related = defaultdict(set)
    if view != "U":
        for conclusion in rules.confirmed:
            roots = conclusion.history_roots if view == "H" else conclusion.current_roots
            charge(1 + len(roots))
            for root in roots:
                related[root].add((conclusion.predicate, _argument_key(conclusion.arguments)))
    independent = set()
    for group, state in sources:
        for conclusion in group:
            charge(1)
            for position, root in enumerate(conclusion.proof_roots):
                charge(1)
                independent.add(root)
                alignment = conclusion.proof_alignment
                yield _Family(
                    nodes[root],
                    conclusion,
                    state,
                    alignment[position] if alignment else (),
                    comparison_families=frozenset(related[root]),
                )
    if view == "U":
        return
    for conclusion in rules.confirmed:
        charge(1)
        roots, alignment = (
            (conclusion.history_roots, conclusion.history_alignment)
            if view == "H"
            else (conclusion.current_roots, conclusion.current_alignment)
        )
        for root in roots:
            charge(1)
            if root not in independent:
                yield _Family(
                    nodes[root],
                    conclusion,
                    InferenceVerification.CONFIRMED,
                    alignment,
                    True,
                    frozenset(related[root]),
                )


def _selected_claims(
    choices: tuple[tuple[GraphClaim, ...], ...],
    charge: Charge,
    claims: tuple[GraphClaim, ...] = (),
) -> Iterator[tuple[GraphClaim, ...]]:
    if len(claims) == len(choices):
        yield claims
        return
    for item in choices[len(claims)]:
        charge(len(claims) + 1)
        origin = original_claim_key(item)[0]
        if any(
            original_claim_key(old)[0] == origin and old.source != item.source for old in claims
        ):
            continue
        yield from _selected_claims(choices, charge, (*claims, item))


def _leaves(root: ProofNode, nodes: tuple[ProofNode, ...]) -> tuple[ProofNode, ...]:
    return tuple(nodes[child] for child in root.children) if root.children else (root,)


def _positive_leaves(leaves: tuple[ProofNode, ...]) -> tuple[GraphClaim, ...]:
    return tuple(node.claim for node in leaves if node.claim is not None and node.claim.eligible)


def _selection_key(root: ProofNode, claims: tuple[GraphClaim, ...]) -> tuple:
    return (
        root.rule_id,
        root.rule_version,
        _argument_key(root.arguments),
        tuple(map(claim_key, claims)),
    )


def _active(claim: GraphClaim, index: ViewIndex) -> bool:
    window = index.times.get(claim_key(claim))
    return (
        claim.source.kind is EntityEvidenceKind.PENDING
        or index.observed_since < claim.source.observed_at <= index.assessed_at
    ) and (window is None or window.valid_from <= index.assessed_at < window.valid_until)


def _replay(
    index: ViewIndex,
    rule: InferenceRule | None,
    family: _Family,
    claims: tuple[GraphClaim, ...],
    mention: MentionEvidenceReference | None,
) -> tuple[Application, tuple[JoinRequirement, ...]] | None:
    root = family.root
    if rule is None:
        if len(claims) != 1 or root.rule_id not in (None, "direct_statement"):
            return None
        claim = claims[0]
        args = arguments(terms(claim))
        if mention is not None:
            args = tuple(
                InferenceArgument(entity=arg.entity, alias=old.alias)
                if arg.entity is not None and old.alias is not None
                else arg
                for arg, old in zip(args, root.arguments, strict=True)
            )
        app = Application(
            predicate=claim.statement.predicate,
            arguments=args,
            rule_id="",
            rule_version="",
            claims=claims,
            mention=mention,
        )
        return index.check(app), ()

    ordered = _ordered_body(rule, index)
    if len(ordered) != len(claims):
        return None
    definitions = {variable.name: variable for variable in rule.variables}
    binding = Binding()
    limits = InferenceLimits()
    scratch = SearchResults()
    for atom, claim in zip(ordered, claims, strict=True):
        index.budget.take()
        if claim.statement.predicate != atom.predicate:
            return None
        binding = binding.extend(atom, claim, definitions, index, limits, scratch)
        if binding is None:
            return None
    head = arguments(tuple(binding.variables[var][0] for var in rule.head_arguments))
    if _argument_key(head) != _argument_key(root.arguments):
        return None

    distinctions = _distinctions(rule, binding)
    if not index.consistent(binding.links, distinctions):
        return None
    distinct_links = []
    uncertain = bool(binding.unresolved)
    for pair in distinctions:
        support = index.distinct_support(pair)
        if support is None:
            uncertain = True
        else:
            distinct_links.extend(support)
    checked = index.check(
        Application(
            predicate=rule.head_predicate,
            arguments=head,
            rule_id=rule.rule_id,
            rule_version=rule.version,
            claims=claims,
            links=binding.links,
            mode=Mode.POTENTIAL if uncertain else Mode.CONFIRMED,
            distinctions=distinctions,
            distinction_links=tuple(dict.fromkeys(distinct_links)),
        ),
        require_validity=rule.require_known_validity,
    )
    return checked, _literal_joins(ordered, claims, index.budget.take)


def _literal_joins(
    atoms: list[RuleAtom], claims: tuple[GraphClaim, ...], charge: Charge
) -> tuple[JoinRequirement, ...]:
    """A rule's repeated literal variable is an explicit value join across inputs."""
    by_variable = defaultdict(list)
    requirements = []
    for atom, claim in zip(atoms, claims, strict=True):
        if claim.object_entity is not None:
            continue
        _, value = terms(claim)
        for prior in by_variable[atom.object]:
            charge(1)
            if prior.source.operation_id != claim.source.operation_id:
                key = recipient_join_key(
                    "n2sf-rule-literal", value.datatype, value.model_dump_json()
                )
                requirements.append(
                    JoinRequirement(prior.subject, claim.subject, (JoinKey(key, ()),))
                )
        by_variable[atom.object].append(claim)
    return tuple(requirements)


def _exact_link_endpoint(
    endpoint: CrossInputEntityReference, claims: tuple[GraphClaim, ...]
) -> CrossInputEntityReference | None:
    # Every premise endpoint must come from the occurrence selected for its analysis.
    occurrences = {
        claim.source.operation_id
        for claim in claims
        if (claim.source.scope, claim.source.kind, claim.source.input_id, claim.source.analysis_id)
        == endpoint.local_key[:-1]
    }
    if len(occurrences) != 1:
        return None
    return endpoint.model_copy(update={"operation_id": next(iter(occurrences))})


def _join_requirements(
    app: Application, assertions: dict[UUID, VerifiedIdentifier], charge: Charge
) -> tuple[JoinRequirement, ...]:
    links = dict.fromkeys((*app.links, *app.distinction_links))
    required = []
    for link in links:
        charge(1)
        left = _exact_link_endpoint(link.left, app.claims)
        right = _exact_link_endpoint(link.right, app.claims)
        by_endpoint = {left: {}, right: {}}
        reason = {
            IdentityLinkStatus.MATCH: IdentityReason.VERIFIED_IDENTIFIER,
            IdentityLinkStatus.NO_MATCH: IdentityReason.IDENTIFIER_COLLISION,
        }.get(link.status)
        if left is not None and right is not None and reason is not None:
            for support in link.support:
                if support.reason is not reason:
                    continue
                for reference in support.assertions:
                    charge(1)
                    record = assertions.get(reference.assertion_id)
                    if (
                        record is None
                        or record.entity != reference.entity
                        or record.entity not in by_endpoint
                    ):
                        continue
                    key = (record.issuer, record.namespace, record.value)
                    by_endpoint[record.entity].setdefault(key, record.assertion_id)
        left_keys, right_keys = by_endpoint[left], by_endpoint[right]
        charge(len(left_keys) + len(right_keys))
        options = []
        if link.status is IdentityLinkStatus.MATCH:
            for key in sorted(left_keys.keys() & right_keys.keys()):
                options.append(JoinKey(recipient_join_key(*key), (left_keys[key], right_keys[key])))
        elif link.status is IdentityLinkStatus.NO_MATCH:
            for lhs in sorted(left_keys):
                for rhs in sorted(right_keys):
                    charge(1)
                    if lhs[:2] == rhs[:2] and lhs[2] != rhs[2]:
                        options.append(
                            JoinKey(
                                recipient_join_key(*lhs),
                                (left_keys[lhs], right_keys[rhs]),
                                recipient_join_key(*rhs),
                            )
                        )
        required.append(JoinRequirement(left or link.left, right or link.right, tuple(options)))
    return tuple(required)


def _exact_output(
    app: Application, root: int, joins: tuple[JoinRequirement, ...]
) -> CombinationOutputReference:
    logical_arguments = []
    for argument in app.arguments:
        value = argument.model_dump(mode="json")
        if value["entity"] is not None:
            del value["entity"]["kind"]
            del value["entity"]["operation_id"]
        logical_arguments.append(value)
    content = ("n2sf-risk-output/v1", app.predicate, logical_arguments)
    content_digest = sha256(dumps(content, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    subject = (
        "n2sf-risk-proof/v1",
        content_digest,
        app.rule_id,
        app.rule_version,
        app.predicate,
        [arg.model_dump(mode="json") for arg in app.arguments],
        [
            (claim.source.model_dump(mode="json"), claim.statement.model_dump(mode="json"))
            for claim in app.claims
        ],
        [leaf.model_dump(mode="json") for leaf in app.validity],
        [link.model_dump(mode="json") for link in app.links],
        [link.model_dump(mode="json") for link in app.distinction_links],
        [link.model_dump(mode="json") for link in app.refutation_links],
        [
            (left.model_dump(mode="json"), right.model_dump(mode="json"))
            for left, right in app.distinctions
        ],
        [
            (claim.source.model_dump(mode="json"), claim.statement.model_dump(mode="json"))
            for claim in app.blockers
        ],
        [
            (
                join.left.model_dump(mode="json"),
                join.right.model_dump(mode="json"),
                [
                    (option.means, list(map(str, option.assertions)), option.right_means)
                    for option in join.options
                ],
            )
            for join in joins
        ],
        app.mention.model_dump(mode="json") if app.mention is not None else None,
    )
    digest = sha256(dumps(subject, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    return CombinationOutputReference(
        output_id=UUID(hex=content_digest[:32]),
        content_digest=content_digest,
        proof_root=root,
        proof_digest=digest,
    )


def _replay_family(
    family: _Family,
    view: View,
    index: ViewIndex,
    nodes: tuple[ProofNode, ...],
    originals: dict[tuple, list[GraphClaim]],
    registry: RuleRegistry,
    by_rule: dict[tuple[str, str], InferenceRule],
    assertions: dict[UUID, VerifiedIdentifier],
    entity_keys: dict[CrossInputEntityReference, frozenset[str]],
    invalid_times: set[tuple[UUID, UUID]],
    declared: dict[tuple, int],
    charge: Charge,
    issue: Issue,
) -> Iterator[ProofWitness]:
    root = family.root
    charge(1 + len(root.children) + len(family.alignment))
    leaves = _leaves(root, nodes)
    positives = _positive_leaves(leaves)
    mention = next((item.mention for item in leaves if item.mention is not None), None)
    rule = by_rule.get((root.rule_id, root.rule_version))
    if rule is None and root.rule_id not in (None, "direct_statement"):
        # Unregistered attributions cannot serve as institutional proof rules.
        return
    if not positives:
        issue(MandatoryCheck.ISSUANCE, "proof_leaf_missing")
        return

    choices = []
    for claim in positives:
        group = originals.get(original_claim_key(claim), ())
        charge(len(group) + 1)
        if not any(candidate == claim for candidate in group):
            issue(MandatoryCheck.ISSUANCE, "proof_source_mismatch")
            return
        choices.append(tuple(candidate for candidate in group if _active(candidate, index)))
    alignment = tuple(nodes[node].identity_link for node in family.alignment)
    if any(link is None for link in alignment):
        issue(MandatoryCheck.ISSUANCE, "proof_alignment_malformed")
        return
    proof = (
        ProofRuleReference(
            registry_version=registry.version, rule_id=rule.rule_id, rule_version=rule.version
        )
        if rule is not None
        else None
    )
    matched = False
    selection_exists = False
    for claims in _selected_claims(tuple(choices), charge):
        declared_root = declared.get(_selection_key(root, claims), root.node_id)
        if declared_root != root.node_id:
            continue
        selection_exists = True
        reproduced = _replay(index, rule, family, claims, mention)
        if reproduced is None:
            continue
        matched = True
        replay, literal_joins = reproduced
        state = {
            Mode.CONFIRMED: InferenceVerification.CONFIRMED,
            Mode.POTENTIAL: InferenceVerification.POTENTIAL,
            Mode.REJECTED: InferenceVerification.REJECTED,
        }[replay.mode]
        if state is InferenceVerification.CONFIRMED and family.inference is not state:
            state = InferenceVerification.POTENTIAL
        if any(claim_key(claim) in invalid_times for claim in (*replay.claims, *replay.blockers)):
            state = InferenceVerification.POTENTIAL
        joins = (*_join_requirements(replay, assertions, charge), *literal_joins)
        yield ProofWitness(
            view=view,
            root=root.node_id,
            proof=proof,
            predicate=replay.predicate,
            arguments=replay.arguments,
            original_novelty=family.conclusion.novelty,
            claims=replay.claims,
            links=replay.links,
            refutations=replay.blockers,
            interval=replay.interval,
            validity=replay.validity,
            inference=state,
            output=_exact_output(replay, root.node_id, joins),
            family=(replay.predicate, _argument_key(replay.arguments)),
            alignments=alignment,
            join_keys=joins,
            distinction_links=replay.distinction_links,
            refutation_links=replay.refutation_links,
            comparison_only=family.comparison_only,
            comparison_families=family.comparison_families
            | {(family.conclusion.predicate, _argument_key(family.conclusion.arguments))},
            head_identity_keys=tuple(
                (arg.entity, entity_keys[arg.entity])
                for arg in replay.arguments
                if arg.entity is not None and arg.entity in entity_keys
            ),
        )
    if selection_exists and not matched:
        issue(MandatoryCheck.IDENTITY, "proof_family_not_reproduced")


def iter_proofs(
    context: tuple[Projection, RuleRegistry],
    result: HybridInferenceResult,
    *,
    authority: IdentityAuthoritySnapshot | None,
    validity: tuple[ClaimValidity, ...],
    assessed_at: datetime,
    observed_since: datetime,
    charge: Charge,
    issue: Issue,
) -> Iterator[ProofWitness]:
    """Yield exact occurrence alternatives without mixing issued proof families."""
    projection, registry = context
    charge(len(validity) + len(registry.rules) + len(result.rules.proof.nodes))
    by_rule = {(rule.rule_id, rule.version): rule for rule in registry.rules}
    assert projection.combined is not None and projection.current is not None
    budget = _ReplayBudget(charge)
    problems = set()
    times = _validity(projection.combined, frozenset(validity), budget, problems)
    invalid_times = {(item.source.operation_id, item.statement_id) for item in validity}.difference(
        times
    )
    if problems:
        issue(MandatoryCheck.TIME, "proof_validity_unavailable")
    assertion_values = authority.assertions if authority is not None else ()
    charge(len(assertion_values))
    assertions = {item.assertion_id: item for item in assertion_values}
    means_by_entity = defaultdict(set)
    for item in assertion_values:
        means_by_entity[item.entity].add(
            recipient_join_key(item.issuer, item.namespace, item.value)
        )
    entity_keys = {entity: frozenset(keys) for entity, keys in means_by_entity.items()}

    views: tuple[tuple[View, GraphView], ...] = (
        ("U", projection.combined),
        ("H", projection.history),
        ("P", projection.current),
    )
    for label, view in views:
        exclusions = projection.exclusions if label == "U" else projection.history_exclusions
        if label == "P":
            exclusions = {}
        index = ViewIndex(
            view,
            projection.names,
            exclusions,
            times,
            budget,
            assessed_at=assessed_at,
            observed_since=observed_since,
        )
        originals = defaultdict(list)
        for claim in view.claims:
            charge(1)
            if claim.eligible:
                originals[original_claim_key(claim)].append(claim)
        nodes = result.rules.proof.nodes
        families = tuple(_families(result, label, charge))
        declared = {}
        for family in families:
            root = family.root
            charge(1 + len(root.children))
            claim_leaves = _positive_leaves(_leaves(root, nodes))
            declared.setdefault(_selection_key(root, claim_leaves), root.node_id)
        seen = set()
        for family in families:
            for witness in _replay_family(
                family,
                label,
                index,
                nodes,
                originals,
                registry,
                by_rule,
                assertions,
                entity_keys,
                invalid_times,
                declared,
                charge,
                issue,
            ):
                charge(1)
                if witness.output.proof_digest not in seen:
                    seen.add(witness.output.proof_digest)
                    yield witness
