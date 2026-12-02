"""Snapshot-bound rule inference and independent novelty checking."""

from dataclasses import dataclass, field
from threading import RLock
from weakref import ReferenceType, ref

from security_engine.core.extraction.vocabulary import EntityType, Predicate
from security_engine.core.models import (
    CoverageStatus,
    IdentityAuthoritySnapshot,
    IdentityIssue,
    IdentityLinkStatus,
    LiteralDatatype,
    PendingExposure,
    ScopeKey,
    StatementOrigin,
)

from ._graph_models import GraphView, KnowledgeGraphSnapshot
from ._graph_projection import ClaimKey, Projection, claim_key, empty_view
from ._inference_comparison import Comparison, Support
from ._inference_models import (
    ClaimValidity,
    InferenceConclusion,
    InferenceIssue,
    InferenceLimits,
    InferenceNovelty,
    InferenceResult,
    InferenceRule,
    LiteralConstraint,
    ProofDAG,
    ProofNode,
    RuleAtom,
    RuleRegistry,
    RuleVariable,
)
from ._inference_search import (
    Alternatives,
    Application,
    Mode,
    SearchResults,
    ViewIndex,
    WorkBudget,
    WorkLimit,
    derive_attributions,
    derive_rules,
)
from .knowledge_graph import KnowledgeGraphRetriever

_ACTORS = tuple(
    str(kind) for kind in (EntityType.PERSON, EntityType.ORGANIZATION, EntityType.DEPARTMENT)
)
_OPERATED = tuple(
    str(kind)
    for kind in (
        EntityType.INFORMATION_SYSTEM,
        EntityType.NETWORK,
        EntityType.PROJECT,
        EntityType.FACILITY,
        EntityType.DEVICE,
    )
)
_EVALUATED = (*_OPERATED, str(EntityType.DOCUMENT))
_NO_SUPPORT = Support()


def _association(
    predicate: str,
    first: Predicate,
    second: Predicate,
    targets: tuple[str, ...],
    values: tuple[LiteralDatatype, ...],
    constraint: LiteralConstraint,
) -> InferenceRule:
    return InferenceRule(
        rule_id=predicate,
        version="1",
        variables=(
            RuleVariable(name="actor", entity_types=_ACTORS),
            RuleVariable(name="target", entity_types=targets),
            RuleVariable(name="value", literal_types=values, literal_constraint=constraint),
        ),
        body=(
            RuleAtom(predicate=first.value, subject="actor", object="target"),
            RuleAtom(predicate=second.value, subject="target", object="value"),
        ),
        head_predicate=predicate,
        head_arguments=("actor", "target", "value"),
    )


DEFAULT_INFERENCE_REGISTRY = RuleRegistry(
    version="6.6.1",
    rules=(
        _association(
            "operating_schedule",
            Predicate.OPERATES,
            Predicate.SCHEDULED_FOR,
            _OPERATED,
            (LiteralDatatype.STRING,),
            LiteralConstraint.ISO_DATE,
        ),
        _association(
            "responsible_evaluation",
            Predicate.RESPONSIBLE_FOR,
            Predicate.EVALUATION,
            _EVALUATED,
            (LiteralDatatype.STRING, LiteralDatatype.INTEGER),
            LiteralConstraint.NONBLANK,
        ),
    ),
)


@dataclass(frozen=True, slots=True)
class _IssuedResult:
    result: ReferenceType[InferenceResult] = field(repr=False)
    validity: frozenset[ClaimValidity] = field(repr=False)


class RuleInferenceEngine:
    """Evaluate rules over exact scoped views issued by a knowledge graph retriever."""

    def __init__(
        self,
        retriever: KnowledgeGraphRetriever,
        *,
        registry: RuleRegistry | None = None,
        limits: InferenceLimits | None = None,
    ) -> None:
        self._retriever = retriever
        self._registry = (
            RuleRegistry.model_validate(registry)
            if registry is not None
            else DEFAULT_INFERENCE_REGISTRY
        )
        self._limits = (
            InferenceLimits.model_validate(limits) if limits is not None else InferenceLimits()
        )
        self._issued: dict[int, _IssuedResult] = {}
        self._lock = RLock()

    def evaluate(
        self,
        scope: ScopeKey | None,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
        validity: tuple[ClaimValidity, ...] = (),
    ) -> InferenceResult:
        snapshot = self._retriever.build(scope, authority=authority, current=current)
        return self.infer(snapshot, authority=authority, current=current, validity=validity)

    def infer(
        self,
        snapshot: KnowledgeGraphSnapshot,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
        validity: tuple[ClaimValidity, ...] = (),
    ) -> InferenceResult:
        """Evaluate verified claims with explicit validity from a trusted caller."""
        projection = self._retriever._inference_projection(snapshot)
        if projection is None:
            issue = (
                InferenceIssue.GRAPH_UNAVAILABLE
                if snapshot.issues
                else InferenceIssue.STALE_SNAPSHOT
            )
            return self._failed(snapshot, issue)
        if not self._retriever.is_current(snapshot, authority=authority, current=current):
            issue = (
                InferenceIssue.STALE_SNAPSHOT
                if snapshot.token is not None
                else InferenceIssue.GRAPH_UNAVAILABLE
            )
            return self._failed(snapshot, issue)
        budget = WorkBudget(self._limits.max_work_items)
        try:
            budget.take(len(validity))
            annotations = frozenset(ClaimValidity.model_validate(item) for item in validity)
            result = self._analyze(snapshot, projection, annotations, budget)
        except WorkLimit:
            return self._failed(snapshot, InferenceIssue.WORK_LIMIT, work_items=budget.used)
        if not self._retriever.is_current(snapshot, authority=authority, current=current):
            return self._failed(snapshot, InferenceIssue.STALE_SNAPSHOT, work_items=budget.used)
        return self._issue(result, annotations)

    def is_current(
        self,
        result: InferenceResult,
        *,
        authority: IdentityAuthoritySnapshot | None = None,
        current: PendingExposure | None = None,
        validity: tuple[ClaimValidity, ...] = (),
    ) -> bool:
        """Check provenance and freshness before an issued result is acted on."""
        with self._lock:
            issued = self._issued.get(id(result))
            if issued is None or issued.result() is not result:
                return False
        if len(validity) > self._limits.max_work_items:
            return False
        annotations = frozenset(ClaimValidity.model_validate(item) for item in validity)
        return issued.validity == annotations and self._retriever.is_current(
            result.snapshot, authority=authority, current=current
        )

    def _analyze(
        self,
        snapshot: KnowledgeGraphSnapshot,
        projection: Projection,
        annotations: frozenset[ClaimValidity],
        budget: WorkBudget,
    ) -> InferenceResult:
        issues = set()
        strongest = snapshot.combined or snapshot.history
        if snapshot.current is None:
            issues.add(InferenceIssue.CURRENT_REQUIRED)
        times = _validity(strongest, annotations, budget, issues)
        combined, union = self._search(snapshot.combined, projection, times, budget, combined=True)
        history, h = self._search(snapshot.history, projection, times, budget)
        current, c = self._search(snapshot.current, projection, times, budget)
        for view in (union, h, c):
            issues.update(view.issues)

        proof = _ProofBuilder()
        findings = []
        if combined is not None:
            _compare_results(
                combined,
                union,
                history,
                h,
                current,
                c,
                projection.repeated_current,
                proof,
                issues,
                findings,
            )
        coverage = CoverageStatus.COMPLETE
        if issues or strongest.coverage is not CoverageStatus.COMPLETE:
            coverage = (
                CoverageStatus.PARTIAL
                if strongest.entities or strongest.claims
                else CoverageStatus.FAILED
            )
        # Writing the immutable output is linear in the separately bounded witness count.
        result = InferenceResult.model_construct(
            snapshot=snapshot,
            registry_version=self._registry.version,
            coverage_issues=strongest.coverage_issues,
            identity_issues=strongest.identity_issues,
            graph_issues=snapshot.issues,
            issues=tuple(sorted(issues)),
            coverage=coverage,
            history=_render_group(h, Mode.CONFIRMED, InferenceNovelty.HISTORY, proof, history),
            current=_render_group(c, Mode.CONFIRMED, InferenceNovelty.CURRENT, proof, current),
            confirmed=tuple(findings),
            potential=_render_group(
                union, Mode.POTENTIAL, InferenceNovelty.UNDETERMINED, proof, combined
            ),
            rejected=_render_group(
                union, Mode.REJECTED, InferenceNovelty.UNDETERMINED, proof, combined
            ),
            proof=ProofDAG(nodes=tuple(proof.nodes)),
            work_items=budget.used,
        )
        return result

    def _search(
        self,
        view: GraphView | None,
        projection: Projection,
        times: dict[ClaimKey, ClaimValidity],
        budget: WorkBudget,
        *,
        combined: bool = False,
    ) -> tuple[ViewIndex | None, SearchResults]:
        output = SearchResults()
        index = None
        if view is not None:
            exclusions = projection.exclusions if combined else projection.history_exclusions
            try:
                index = ViewIndex(view, projection.names, exclusions, times, budget)
                if any(link.status is IdentityLinkStatus.UNRESOLVED for link in view.links):
                    output.issues.add(InferenceIssue.IDENTITY_UNRESOLVED)
                derive_rules(index, output, self._registry.rules, self._limits)
                derive_attributions(index, output, self._limits, cross_side_only=combined)
            except WorkLimit:
                output.issues.add(InferenceIssue.WORK_LIMIT)
        return index, output

    def _issue(
        self, result: InferenceResult, validity: frozenset[ClaimValidity]
    ) -> InferenceResult:
        key = id(result)
        owner = ref(self)

        def clear(reference: ReferenceType[InferenceResult]) -> None:
            engine = owner()
            if engine is not None:
                with engine._lock:
                    issued = engine._issued.get(key)
                    if issued is not None and issued.result is reference:
                        del engine._issued[key]

        with self._lock:
            self._issued[key] = _IssuedResult(ref(result, clear), validity)
        return result

    def _failed(
        self, prior: KnowledgeGraphSnapshot, issue: InferenceIssue, *, work_items: int = 0
    ) -> InferenceResult:
        view = prior.combined or prior.history
        snapshot = KnowledgeGraphSnapshot.model_construct(
            scope=prior.scope,
            token=None,
            history=empty_view(view.coverage_issues, view.identity_issues),
            issues=prior.issues,
        )
        return InferenceResult.model_construct(
            snapshot=snapshot,
            registry_version=self._registry.version,
            coverage=CoverageStatus.FAILED,
            coverage_issues=view.coverage_issues,
            graph_issues=prior.issues,
            identity_issues=view.identity_issues,
            issues=(issue,),
            work_items=work_items,
        )


def _validity(
    view: GraphView,
    annotations: frozenset[ClaimValidity],
    budget: WorkBudget,
    issues: set[InferenceIssue],
) -> dict[ClaimKey, ClaimValidity]:
    if not annotations:
        return {}
    budget.take(len(view.claims))
    originals = {claim_key(claim): claim for claim in view.claims}
    accepted = {}
    invalid = set()
    for annotation in annotations:
        key = annotation.source.operation_id, annotation.statement_id
        claim = originals.get(key)
        if (
            claim is None
            or annotation.source != claim.source
            or claim.statement.origin is not StatementOrigin.EXTRACTED
            or not any(
                span.start <= annotation.source_span.start < annotation.source_span.end <= span.end
                for span in claim.statement.source_spans
            )
            or key in accepted
        ):
            issues.add(InferenceIssue.VALIDITY_UNAVAILABLE)
            invalid.add(key)
        else:
            accepted[key] = annotation
    return {key: item for key, item in accepted.items() if key not in invalid}


class _ProofBuilder:
    def __init__(self) -> None:
        self.nodes: list[ProofNode] = []
        self.ids = {}

    def add(self, key: tuple, **details) -> int:
        if key not in self.ids:
            node_id = len(self.nodes)
            self.nodes.append(ProofNode.model_construct(node_id=node_id, **details))
            self.ids[key] = node_id
        return self.ids[key]

    def root(self, application: Application) -> int:
        children = [
            self.add(
                (
                    "claim",
                    *claim_key(claim),
                    claim.subject_canonical_id,
                    claim.object_canonical_id,
                    claim.novel_current,
                ),
                claim=claim,
            )
            for claim in (*application.claims, *application.blockers)
        ]
        children.extend(self.links(application.links, "premise"))
        children.extend(self.links(application.refutation_links, "refutation"))
        children.extend(self.links(application.distinction_links, "distinctness"))
        if application.mention is not None:
            children.append(self.add(("mention", application.mention), mention=application.mention))
        children.extend(
            self.add(("validity", item), validity=item) for item in application.validity
        )
        root = tuple(dict.fromkeys(children))
        if not application.rule_id and len(root) == 1:
            return root[0]
        rule_id = application.rule_id or "direct_statement"
        version = application.rule_version or "1"
        return self.add(
            (
                "rule",
                rule_id,
                version,
                application.predicate,
                application.arguments,
                application.distinctions,
                root,
            ),
            children=root,
            rule_id=rule_id,
            rule_version=version,
            predicate=application.predicate,
            arguments=application.arguments,
            distinct_entities=application.distinctions,
        )

    def links(self, links, role: str = "alignment") -> tuple[int, ...]:
        return tuple(
            self.add(("link", link, role), identity_link=link, identity_role=role) for link in links
        )


def _render(
    alternatives: Alternatives,
    novelty: InferenceNovelty,
    proof: _ProofBuilder,
    index: ViewIndex,
    *,
    h: Support = _NO_SUPPORT,
    c: Support = _NO_SUPPORT,
) -> InferenceConclusion:
    first = alternatives.examples[0]
    start, end = first.interval or (None, None)
    return InferenceConclusion.model_construct(
        predicate=first.predicate,
        arguments=first.arguments,
        novelty=novelty,
        proof_roots=tuple(proof.root(item) for item in alternatives.examples),
        proof_alignment=tuple(
            proof.links(index.align(first.arguments, app.arguments) or ())
            for app in alternatives.examples
        ),
        history_roots=(proof.root(h.application),) if h.application is not None else (),
        current_roots=(proof.root(c.application),) if c.application is not None else (),
        history_alignment=proof.links(h.alignment),
        current_alignment=proof.links(c.alignment),
        valid_from=start,
        valid_until=end,
    )


def _render_group(
    view: SearchResults,
    mode: Mode,
    novelty: InferenceNovelty,
    proof: _ProofBuilder,
    index: ViewIndex | None,
) -> tuple[InferenceConclusion, ...]:
    if index is None:
        return ()
    return tuple(
        _render(alternatives, novelty, proof, index)
        for key, alternatives in view.groups[mode].items()
        if mode is not Mode.POTENTIAL or key not in view.groups[Mode.CONFIRMED]
    )


def _compare_results(
    combined: ViewIndex,
    union: SearchResults,
    history: ViewIndex | None,
    h: SearchResults,
    current: ViewIndex | None,
    c: SearchResults,
    repeated: bool,
    proof: _ProofBuilder,
    issues: set[InferenceIssue],
    findings: list[InferenceConclusion],
) -> None:
    known = (
        history is not None
        and current is not None
        and history.view.coverage is CoverageStatus.COMPLETE
        and current.view.coverage is CoverageStatus.COMPLETE
        and not {
            InferenceIssue.CONCLUSION_LIMIT,
            InferenceIssue.WORK_LIMIT,
            InferenceIssue.VALIDITY_UNAVAILABLE,
        }
        & issues
        and not set(combined.view.identity_issues).difference(
            {IdentityIssue.UNRESOLVED_CANDIDATES, IdentityIssue.IDENTITY_CONFLICT}
        )
        and not repeated
    )
    compared = set()
    try:
        if history is not None and current is not None:
            old, present = Comparison(history, h, combined), Comparison(current, c, combined)
            for key, alternatives in union.groups[Mode.CONFIRMED].items():
                representative = alternatives.examples[0].arguments
                found_at_h, found_at_c = (
                    old.find(key, representative),
                    present.find(key, representative),
                )
                from_history, from_current = found_at_h.application, found_at_c.application
                if from_history is not None and from_current is not None:
                    novelty = InferenceNovelty.BOTH
                elif from_history is not None:
                    novelty = InferenceNovelty.HISTORY
                elif from_current is not None:
                    novelty = InferenceNovelty.CURRENT
                elif (
                    known
                    and alternatives.uses_both
                    and not (found_at_h.uncertain or found_at_c.uncertain)
                ):
                    novelty = InferenceNovelty.NEW_COMBINATION
                else:
                    novelty = InferenceNovelty.UNDETERMINED
                findings.append(
                    _render(alternatives, novelty, proof, combined, h=found_at_h, c=found_at_c)
                )
                compared.add(key)
    except WorkLimit:
        issues.add(InferenceIssue.WORK_LIMIT)
    findings.extend(
        _render(alternatives, InferenceNovelty.UNDETERMINED, proof, combined)
        for key, alternatives in union.groups[Mode.CONFIRMED].items()
        if key not in compared
    )
