"""Offline Phase 6.9 comparison on an already issued cross-input snapshot."""

import json
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import cache
from itertools import chain, combinations, permutations, product
from time import monotonic

from security_engine.core.models import (
    CoverageStatus,
    EntityEvidenceKind,
    IdentityAuthoritySnapshot,
    IdentityLink,
    IdentityLinkStatus,
    LiteralValue,
    PendingExposure,
)
from security_engine.engines.aggregation import (
    DEFAULT_INFERENCE_REGISTRY,
    ClaimValidity,
    InferenceIssue,
    InferenceLimits,
    InferenceResult,
    InferenceRule,
    KnowledgeGraphRetriever,
    KnowledgeGraphSnapshot,
    RuleAtom,
    RuleInferenceEngine,
    RuleRegistry,
    RuleVariable,
    SemanticIssue,
    SemanticLimits,
)
from security_engine.engines.aggregation._graph_models import GraphIssue
from security_engine.engines.aggregation._graph_projection import LocalEntityKey, coverage_status
from security_engine.engines.aggregation._inference_search import (
    Term,
    ViewIndex,
    WorkBudget,
    WorkLimit,
    _ordered_body,
    terms,
)
from security_engine.engines.aggregation._semantic_context import (
    Candidate,
    PromptContext,
    Row,
    prepare_context,
)
from security_engine.engines.aggregation._semantic_models import (
    _BUSINESS_ATTRIBUTES,
    _REIDENTIFICATION_ROLES,
    SemanticFinding,
    SemanticMetrics,
    SemanticProposal,
    SemanticRejection,
    SemanticResponse,
)
from security_engine.engines.aggregation._semantic_validation import (
    _ACTOR_TYPES,
    _BUSINESS,
    _BUSINESS_RULES,
    _REIDENTIFICATION,
    Verified,
    _competing_values,
    _crosses_views,
    _DirectIdentity,
    verify_response,
)
from security_engine.engines.aggregation.hybrid_inference import _Deadline, _SemanticBudget
from security_engine.engines.aggregation.rule_inference import _validity

# The existing SemanticResponse schema accepts at most 12 proposals per response.
_MAX_PROPOSALS = 12
_EMPTY_RESPONSE_BYTES = len(SemanticResponse(proposals=()).model_dump_json().encode("utf-8"))
type _ProposalBinding = tuple[str, tuple[str, ...], tuple[str, ...]]
type _PremiseOrder = Callable[[InferenceRule], list[RuleAtom]]


@dataclass(frozen=True, slots=True)
class CandidateComparison:
    rules: InferenceResult = field(repr=False)
    response: SemanticResponse = field(repr=False)
    hypotheses: tuple[SemanticFinding, ...] = field(repr=False)
    matches: tuple[SemanticFinding, ...] = field(repr=False)
    counterevidence: tuple[SemanticFinding, ...] = field(repr=False)
    rejected: tuple[SemanticRejection, ...]
    coverage: CoverageStatus
    issues: tuple[SemanticIssue, ...]
    graph_search_issues: tuple[GraphIssue, ...]
    selected_candidates: int
    selected_claims: int
    proposal_limit_reached: bool
    output_limit_reached: bool
    work_items: int
    response_bytes: int
    enumeration_seconds: float
    verification_seconds: float
    metrics: SemanticMetrics


def compare_candidates(
    retriever: KnowledgeGraphRetriever,
    snapshot: KnowledgeGraphSnapshot,
    *,
    current: PendingExposure | None,
    authority: IdentityAuthoritySnapshot | None = None,
    validity: tuple[ClaimValidity, ...] = (),
    registry: RuleRegistry = DEFAULT_INFERENCE_REGISTRY,
    rule_limits: InferenceLimits | None = None,
    limits: SemanticLimits | None = None,
) -> CandidateComparison:
    """Compare the independent rule replay with bounded, verified alias proposals."""
    started = monotonic()
    limits = limits or SemanticLimits()
    deadline = started + limits.timeout_seconds
    budget = _SemanticBudget(limits.max_work_items, deadline)
    rules_engine = RuleInferenceEngine(retriever, registry=registry, limits=rule_limits)
    bindings = dict(authority=authority, current=current, validity=validity)
    rules = rules_engine.infer(snapshot, **bindings)
    projection = retriever._inference_projection(snapshot)
    context = PromptContext()
    proposals: list[SemanticProposal] = []
    verified = Verified([], [], [], [])
    issues: set[SemanticIssue] = set()
    graph_issues: tuple[GraphIssue, ...] = ()
    response_size = _EMPTY_RESPONSE_BYTES
    proposal_limit_reached = False
    output_limit_reached = limits.max_output_tokens < _EMPTY_RESPONSE_BYTES
    if output_limit_reached:
        issues.add(SemanticIssue.TOKEN_LIMIT)
    selection_seconds = enumeration_seconds = verification_seconds = 0.0

    if rules.snapshot is not snapshot:
        issues.add(
            SemanticIssue.STALE_SNAPSHOT
            if InferenceIssue.STALE_SNAPSHOT in rules.issues
            else SemanticIssue.GRAPH_UNAVAILABLE
        )
    elif projection is None or projection.combined is None or current is None:
        issues.add(SemanticIssue.GRAPH_UNAVAILABLE)
    elif limits.max_calls == 0:
        # Match the hybrid's switch for disabling the proposal stage.
        issues.add(SemanticIssue.CALL_LIMIT)
    elif not output_limit_reached:
        stage_started = monotonic()
        times = {}
        validity_issues: set[InferenceIssue] = set()
        try:
            budget.take(0)
            retrieved = retriever.retrieve(snapshot, authority=authority, current=current)
            graph_issues = retrieved.issues
            if graph_issues:
                issues.add(SemanticIssue.GRAPH_SEARCH_LIMIT)
            if validity and not projection.repeated_current:
                budget.take(len(validity))
                times = _validity(projection.combined, frozenset(validity), budget, validity_issues)
            context = prepare_context(
                retriever, retrieved, projection, current, registry, limits, times, budget, issues
            )
        except WorkLimit:
            issues.add(SemanticIssue.WORK_LIMIT)
        except _Deadline:
            issues.add(SemanticIssue.DEADLINE)
        selection_seconds = monotonic() - stage_started

        if context.request is not None and rules_engine.is_current(rules, **bindings):
            stage_started = monotonic()

            @cache
            def combined_index() -> ViewIndex:
                return ViewIndex(
                    projection.combined, projection.names, projection.exclusions, times, budget
                )

            @cache
            def premise_order(rule: InferenceRule) -> list[RuleAtom]:
                return _ordered_body(rule, combined_index())

            try:
                identity = _DirectIdentity(projection, budget)
                issued_registry = _issued_registry(context, registry, budget)
                registered_heads = {rule.head_predicate for rule in registry.rules}
                # Mirror ViewIndex.types using the entities charged by the identity setup.
                entity_types = {
                    item.reference.local_key: item.entity.entity_type
                    for item in projection.combined.entities
                }
                for proposal in _proposals(
                    context,
                    issued_registry.rules,
                    registered_heads,
                    entity_types,
                    identity,
                    premise_order,
                    budget,
                ):
                    if len(proposals) == _MAX_PROPOSALS:
                        proposal_limit_reached = True
                        break
                    size = len(proposal.model_dump_json().encode("utf-8"))
                    size += response_size + bool(proposals)
                    if size > limits.max_output_tokens:
                        output_limit_reached = True
                        issues.add(SemanticIssue.TOKEN_LIMIT)
                        break
                    proposals.append(proposal)
                    response_size = size
            except WorkLimit:
                issues.add(SemanticIssue.WORK_LIMIT)
            except _Deadline:
                issues.add(SemanticIssue.DEADLINE)
            enumeration_seconds = monotonic() - stage_started

            if proposals and not {SemanticIssue.WORK_LIMIT, SemanticIssue.DEADLINE} & issues:
                stage_started = monotonic()
                if validity_issues:
                    issues.add(SemanticIssue.VALIDITY_UNAVAILABLE)
                try:
                    # The verifier checks each original root's rule ID and version against
                    # this registry while keeping the original conclusion indices and modes.
                    verified = verify_response(
                        SemanticResponse(proposals=tuple(proposals)),
                        context,
                        projection,
                        rules,
                        issued_registry,
                        times,
                        budget,
                        issues,
                    )
                except _Deadline:
                    issues.add(SemanticIssue.DEADLINE)
                verification_seconds = monotonic() - stage_started

    if monotonic() >= deadline:
        issues.add(SemanticIssue.DEADLINE)
    if rules.snapshot is snapshot and not rules_engine.is_current(rules, **bindings):
        issues.add(SemanticIssue.STALE_SNAPSHOT)
        rules = rules_engine._failed(
            snapshot, InferenceIssue.STALE_SNAPSHOT, work_items=rules.work_items
        )
    if {SemanticIssue.STALE_SNAPSHOT, SemanticIssue.DEADLINE} & issues:
        proposals.clear()
        verified = Verified([], [], [], [])

    coverage = rules.coverage
    if coverage is CoverageStatus.COMPLETE and (issues or proposal_limit_reached):
        coverage = coverage_status(
            rules.snapshot.combined or rules.snapshot.history, extra_gap=True
        )
    response = SemanticResponse(proposals=tuple(proposals))
    return CandidateComparison(
        rules=rules,
        response=response,
        hypotheses=tuple(verified.hypotheses),
        matches=tuple(verified.matches),
        counterevidence=tuple(verified.counterevidence),
        rejected=tuple(verified.rejected),
        coverage=coverage,
        issues=tuple(sorted(issues)),
        graph_search_issues=graph_issues,
        selected_candidates=len(context.candidates),
        selected_claims=len(context.rows),
        proposal_limit_reached=proposal_limit_reached,
        output_limit_reached=output_limit_reached,
        work_items=budget.used,
        response_bytes=len(response.model_dump_json().encode("utf-8")),
        enumeration_seconds=enumeration_seconds,
        verification_seconds=verification_seconds,
        metrics=SemanticMetrics(
            estimated_input_tokens=context.estimated_tokens,
            elapsed_seconds=monotonic() - started,
            selection_seconds=selection_seconds,
        ),
    )


def _issued_registry(
    context: PromptContext, registry: RuleRegistry, budget: WorkBudget
) -> RuleRegistry:
    assert context.request is not None
    # PromptContext.rule_heads contains names only. Check the issued declarations.
    issued = json.loads(context.request.messages[1].content)["rules"]
    issued_rules = []
    for rule in registry.rules:
        budget.take()
        declaration = {
            "args": list(rule.head_arguments),
            "premises": [[atom.predicate, atom.subject, atom.object] for atom in rule.body],
        }
        if declaration in issued.get(rule.head_predicate, ()):
            issued_rules.append(rule)
    if len(issued_rules) == len(registry.rules):
        return registry
    return RuleRegistry(version=registry.version, rules=tuple(issued_rules))


def _proposals(
    context: PromptContext,
    issued_rules: tuple[InferenceRule, ...],
    registered_heads: set[str],
    entity_types: dict[LocalEntityKey, str],
    identity: _DirectIdentity,
    premise_order: _PremiseOrder,
    budget: WorkBudget,
) -> Iterator[SemanticProposal]:
    equivalent_rules = {
        rule.head_predicate: rule
        for rule in DEFAULT_INFERENCE_REGISTRY.rules
        if rule in issued_rules
    }
    seen = set()
    for candidate_id, candidate in context.candidates.items():
        by_predicate: dict[str, list[str]] = defaultdict(list)
        eligible = []
        for ref in candidate.support:
            budget.take()
            row = context.rows[ref]
            if row.evidence.claim.eligible:
                eligible.append(ref)
                by_predicate[_predicate(row)].append(ref)
        bindings = _rule_bindings(
            context, by_predicate, issued_rules, entity_types, identity, premise_order, budget
        )
        semantic = _semantic_bindings(
            context, eligible, registered_heads, equivalent_rules, identity, premise_order, budget
        )
        for predicate, args, refs in chain(bindings, semantic):
            support = tuple(ref for ref in candidate.support if ref in refs)
            # Longer graph paths can expose the same citations and related evidence.
            key = predicate, args, support, candidate.context
            if key in seen:
                continue
            seen.add(key)
            across = _crosses_views(tuple(context.rows[ref].evidence.claim for ref in support))
            if across:
                yield SemanticProposal(
                    kind="conclusion",
                    predicate=predicate,
                    arguments=args,
                    evidence=support,
                    candidate=candidate_id,
                )
            for ref in _counterpoints(context, candidate, support, across, identity, budget):
                yield SemanticProposal(
                    kind="counterevidence",
                    predicate=predicate,
                    arguments=args,
                    evidence=(*support, ref),
                    candidate=candidate_id,
                )


def _rule_bindings(
    context: PromptContext,
    by_predicate: dict[str, list[str]],
    issued_rules: tuple[InferenceRule, ...],
    entity_types: dict[LocalEntityKey, str],
    identity: _DirectIdentity,
    premise_order: _PremiseOrder,
    budget: WorkBudget,
) -> Iterator[_ProposalBinding]:
    for rule in issued_rules:
        budget.take()
        definitions = {var.name: var for var in rule.variables}
        for refs in product(*(by_predicate.get(atom.predicate, ()) for atom in rule.body)):
            budget.take()
            if len(set(refs)) != len(refs):
                continue
            arguments = _rule_arguments(
                rule, refs, definitions, context, entity_types, identity, premise_order
            )
            if arguments is not None:
                yield rule.head_predicate, arguments, refs


def _rule_arguments(
    rule: InferenceRule,
    refs: tuple[str, ...],
    definitions: dict[str, RuleVariable],
    context: PromptContext,
    entity_types: dict[LocalEntityKey, str],
    identity: _DirectIdentity,
    premise_order: _PremiseOrder,
) -> tuple[str, ...] | None:
    rows = {body: context.rows[ref].atoms for body, ref in zip(rule.body, refs, strict=True)}
    bound: dict[str, list[str]] = defaultdict(list)
    for body, (left, right) in rows.items():
        bound[body.subject].append(left)
        bound[body.object].append(right)
    unresolved_heads = set()
    for name, aliases in bound.items():
        if not all(
            _typed(context.atoms[ref].term, definitions[name], entity_types) for ref in aliases
        ):
            return None
        for left, right in combinations(dict.fromkeys(aliases), 2):
            connection = identity.connect(
                context.atoms[left].term, context.atoms[right].term, unresolved=True
            )
            if connection is None:
                return None
            if _unresolved(connection) and name in rule.head_arguments:
                unresolved_heads.add(name)

    first = {name: aliases[0] for name, aliases in bound.items()}
    if unresolved_heads:
        # Rule search chooses a representative from the first premise it binds.
        for body in premise_order(rule):
            for name, alias in zip((body.subject, body.object), rows[body], strict=True):
                if name in unresolved_heads:
                    first[name] = alias
                    unresolved_heads.remove(name)
    return tuple(first[name] for name in rule.head_arguments)


def _typed(term: Term, variable: RuleVariable, entity_types: dict[LocalEntityKey, str]) -> bool:
    if isinstance(term, LiteralValue):
        return term.datatype in variable.literal_types
    return entity_types[term.local_key] in variable.entity_types


def _unresolved(connection: tuple[IdentityLink, ...]) -> bool:
    return bool(connection and connection[0].status is IdentityLinkStatus.UNRESOLVED)


def _semantic_bindings(
    context: PromptContext,
    eligible: list[str],
    registered_heads: set[str],
    equivalent_rules: dict[str, InferenceRule],
    identity: _DirectIdentity,
    premise_order: _PremiseOrder,
    budget: WorkBudget,
) -> Iterator[_ProposalBinding]:
    for role_ref, attr_ref in permutations(eligible, 2):
        budget.take()
        role, attr = context.rows[role_ref], context.rows[attr_ref]
        role_name, attr_name = _predicate(role), _predicate(attr)
        # The verifier dispatches registered heads through rule verification first.
        business = _BUSINESS not in registered_heads and attr_name in _BUSINESS_ATTRIBUTES.get(
            role_name, ()
        )
        reidentify = (
            _REIDENTIFICATION not in registered_heads
            and role_name in _REIDENTIFICATION_ROLES
            and attr_name == "identifier"
        )
        if not (business or reidentify):
            continue
        actor_ref, target_ref = role.atoms
        subject_ref, value_ref = attr.atoms
        actor, target = context.atoms[actor_ref], context.atoms[target_ref]
        subject, value = context.atoms[subject_ref], context.atoms[value_ref]
        if actor.side is None or target.side is None or identity.equal(actor.term, target.term):
            continue
        connection = identity.connect(target.term, subject.term, unresolved=True)
        if connection is None:
            continue
        if business and actor.kind in _ACTOR_TYPES and value.side is None:
            equivalent = _BUSINESS_RULES.get((role_name, attr_name))
            rule = equivalent_rules.get(equivalent) if equivalent is not None else None
            if (
                rule is not None
                and _unresolved(connection)
                and premise_order(rule)[0].predicate == attr_name
            ):
                target_ref = subject_ref
            yield _BUSINESS, (actor_ref, target_ref, value_ref), (role_ref, attr_ref)
        if (
            reidentify
            and actor.kind == "person"
            and (
                (value.side is None and value.kind in {"integer", "string"})
                or (value.side is not None and value.kind == "identifier")
            )
        ):
            yield _REIDENTIFICATION, (actor_ref, value_ref), (role_ref, attr_ref)


def _counterpoints(
    context: PromptContext,
    candidate: Candidate,
    support: tuple[str, ...],
    across: bool,
    identity: _DirectIdentity,
    budget: WorkBudget,
) -> Iterator[str]:
    anchors = tuple(context.rows[ref].evidence.claim for ref in support)
    if not across and not any(item.source.kind is EntityEvidenceKind.CONFIRMED for item in anchors):
        return
    for ref in candidate.context:
        budget.take()
        other = context.rows[ref].evidence.claim
        if not across and other.source.kind is not EntityEvidenceKind.PENDING:
            continue
        for anchor in anchors:
            budget.take()
            if anchor.statement.predicate != other.statement.predicate:
                continue
            if identity.connect(anchor.subject, other.subject, unresolved=True) is None:
                continue
            if _competing_values(anchor, other) or (
                not other.eligible
                and identity.connect(terms(anchor)[1], terms(other)[1], unresolved=True) is not None
            ):
                yield ref
                break


def _predicate(row: Row) -> str:
    return row.evidence.claim.statement.predicate
