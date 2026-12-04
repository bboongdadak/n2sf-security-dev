"""Scoped rule-inference gate for the closed synthetic receiver only.

No browser identity, delivery confirmation or institutional risk authority is inferred.
"""

from dataclasses import dataclass, replace
from hashlib import sha256
import asyncio
from contextlib import AbstractAsyncContextManager
from collections.abc import Callable
from security_engine.core.llm import LLMClient
from datetime import datetime
from typing import Literal
from uuid import UUID, uuid4

from security_engine.core.models import (
    AnalysisResult,
    AnalysisStatus,
    CoverageStatus,
    CrossInputEntityReference,
    EntityEvidenceKind,
    EntityReference,
    ExposureEvent,
    ExposureState,
    IdentifierNamespace,
    IdentityAuthoritySnapshot,
    PendingExposure,
    ScopeKey,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
    VerifiedIdentifier,
)
from security_engine.engines.aggregation import (
    DEFAULT_INFERENCE_REGISTRY,
    InferenceNovelty,
    HybridInferenceEngine,
    SemanticLimits,
    KnowledgeGraphRetriever,
    RuleInferenceEngine,
    RuleRegistry,
)
from security_engine.storage.evidence import InMemoryEvidenceStore

from .config import GraphPolicy
from .ledger import PriorDelivery


@dataclass(frozen=True)
class GraphReview:
    status: Literal["clear", "block", "hold"]
    matches: tuple[PriorDelivery, ...] = ()
    predicates: tuple[str, ...] = ()
    coverage: str = "unverified"
    hybrid: dict | None = None
    risk: dict | None = None
    identity_basis: str | None = None

    def summary(self) -> dict:
        return {
            "status": self.status,
            "coverage": self.coverage,
            "rule_predicates": list(self.predicates),
            "matched_history_count": len(self.matches),
            **({"hybrid": self.hybrid} if self.hybrid is not None else {}),
            **({"risk_assessment": self.risk} if self.risk is not None else {}),
            **({"identity_basis": self.identity_basis} if self.identity_basis is not None else {}),
        }


def _project_synthetic_identity(result: AnalysisResult, checked) -> AnalysisResult:
    """Coalesce policy-attested, identical system/operator names inside one input.

    This is an in-memory graph projection, not a modification of the stored
    extraction or receipt. The source mentions, statement IDs and evidence
    spans stay intact. Real-world identity is not implied.
    """
    groups: dict[tuple[str, str], set[UUID]] = {}
    operators: dict[str, set[str]] = {}
    for claim in checked.claims:
        groups.setdefault(("system", claim.system), set()).add(claim.system_id)
        if claim.operator is not None:
            operators.setdefault(claim.system, set()).add(claim.operator)
            if claim.operator_id is None:
                raise ValueError("missing_synthetic_operator")
            groups.setdefault(("operator", claim.operator), set()).add(claim.operator_id)
    if any(len(names) > 1 for names in operators.values()):
        raise ValueError("ambiguous_synthetic_system_name")
    remap = {}
    for ids in groups.values():
        if len(ids) > 1:
            members = [e for e in result.entities if e.entity_id in ids]
            if len({e.entity_type for e in members}) != 1:
                raise ValueError("ambiguous_synthetic_entity_type")
            canonical = members[0].entity_id
            remap.update((i, canonical) for i in ids)
    # A validated schedule already represents its date as a literal value.
    # Extraction may also emit a redundant date entity. It is not an asset
    # or an event identity and has no relationship endpoints in this scope.
    # Preserve its literal and evidence spans, and leave the stored analysis
    # unchanged. Do not create ambiguous cross-request date identity links.
    referenced = {st.subject.entity_id for st in result.statements}
    referenced.update(st.object.entity_id for st in result.statements
                      if isinstance(st.object, EntityReference))
    auxiliary_dates = {e.entity_id for e in result.entities
                       if e.entity_type == "date" and e.entity_id not in referenced}
    removed_mentions = {mid for e in result.entities if e.entity_id in auxiliary_dates
                        for mid in e.mention_ids}
    if not remap and not auxiliary_dates:
        return result
    entities = []
    for e in result.entities:
        if e.entity_id in auxiliary_dates:
            continue
        if remap.get(e.entity_id, e.entity_id) != e.entity_id:
            continue
        if e.entity_id in remap:
            e = e.model_copy(update={"mention_ids": tuple(
                mid for member in result.entities
                if remap.get(member.entity_id) == e.entity_id
                for mid in member.mention_ids
            )})
        entities.append(e)
    def ref(reference):
        return reference.model_copy(update={"entity_id": remap.get(reference.entity_id, reference.entity_id)})
    statements = tuple(st.model_copy(update={"subject": ref(st.subject),
        "object": ref(st.object) if isinstance(st.object, EntityReference) else st.object})
        for st in result.statements)
    projected = result.model_copy(update={"entities": tuple(entities), "statements": statements,
        "mentions": tuple(m for m in result.mentions if m.mention_id not in removed_mentions)})
    return AnalysisResult.model_validate(projected.model_dump(mode="python"))


def _checked_repeat_signature(result: AnalysisResult, approved_id: str):
    """Revalidate the entire synthetic body; compare claim content, not random IDs."""
    from security_engine.engines.classification.synthetic_types import checked_input

    checked = checked_input(result)
    if checked is None or approved_id != f"synthetic-type-{checked.category}":
        return None
    mentions = {m.mention_id: m for m in result.mentions}
    def spans(items):
        return tuple(sorted((item.start, item.end) for item in items))
    endpoints = {
        e.entity_id: (e.entity_type, spans(mentions[mid].source_span for mid in e.mention_ids))
        for e in result.entities
    }
    return tuple(sorted((
        endpoints[st.subject.entity_id], st.predicate,
        ("entity", endpoints[st.object.entity_id]) if isinstance(st.object, EntityReference)
        else ("literal", st.object.datatype.value, st.object.value),
        st.polarity.value, st.certainty.value, st.is_hypothetical,
        spans(st.source_spans),
    ) for st in result.statements))


def _verified_repeat(policy, scope, source_id, current, history) -> bool:
    """Permit only a fresh request for an identical, fully proven received body.

    The caller has replayed authenticated receipts and checked the full rule
    graph. This is not a general exemption for repeated content or IDs.
    """
    if (not policy.synthetic_name_identity or scope.organization_id != "synthetic-local"
            or not source_id.startswith("synthetic-type-")):
        return False
    signature = _checked_repeat_signature(current, source_id)
    if not signature:
        return False
    context = current.input.context
    def matches_scope(value):
        return (value.organization_id == scope.organization_id
                and value.principal_id == scope.principal_id
                and value.session_id == scope.session_id
                and value.direction.value == "input"
                and value.destination_id == context.destination_id)
    if not matches_scope(context) or context.destination_id is None:
        return False
    found = False
    for prior in history:
        earlier = prior.analysis
        if earlier is None:
            return False
        previous = earlier.input.context
        if (not matches_scope(previous)
                or prior.analysis_id != str(earlier.metadata.analysis_id)
                or earlier.input.input_id == current.input.input_id
                or previous.request_id == context.request_id
                or earlier.metadata.analysis_id == current.metadata.analysis_id):
            return False
        if earlier.input.text != current.input.text:
            continue
        if (prior.source_id != source_id
                or previous.destination_id != context.destination_id
                or _checked_repeat_signature(earlier, prior.source_id) != signature):
            return False
        found = True
    return found


async def _review_graph(
    policy: GraphPolicy,
    scope: ScopeKey,
    source_id: str,
    current: AnalysisResult,
    history: list[PriorDelivery],
    now: datetime,
    *,
    semantic_client_factory: Callable[[], AbstractAsyncContextManager[LLMClient]] | None = None,
    semantic_seconds: float = 90.0,
    hypothetical_history: bool = False,
) -> GraphReview:
    """Replay *only* authenticated receipts already verified by SyntheticDelivery._history."""
    if len(history) > 100:
        return GraphReview("hold")
    store = InMemoryEvidenceStore(initial_history_known_empty=True)
    namespace = IdentifierNamespace(
        issuer="synthetic-local-registry", namespace="registered-assets"
    )
    assertions: list[VerifiedIdentifier] = []
    # This namespace is a declared fixture assumption, not a real registry.
    operator_namespace = None
    if policy.synthetic_name_identity:
        if scope.organization_id != "synthetic-local":
            return GraphReview("hold")
        namespace = IdentifierNamespace(issuer="synthetic-local-name-assumption",
                                        namespace="unique-system-name-in-test-scope")
        operator_namespace = IdentifierNamespace(issuer="synthetic-local-name-assumption",
                                        namespace="unique-operator-name-in-test-scope")
    owners: dict[str, str] = {}

    def stage(
        result: AnalysisResult,
        approved_id: str,
        observed: datetime,
        prior: PriorDelivery | None = None,
    ) -> PendingExposure:
        if result.status is not AnalysisStatus.SUCCESS or observed > now:
            raise ValueError("incomplete_graph_input")
        checked = None
        if policy.synthetic_name_identity and approved_id.startswith("synthetic-type-"):
            from security_engine.engines.classification.synthetic_types import checked_input
            checked = checked_input(result)
            if checked is None or approved_id != f"synthetic-type-{checked.category}":
                raise ValueError("category_claim_unverified")
            result = _project_synthetic_identity(result, checked)
        pending = PendingExposure(
            scope=scope,
            operation_id=uuid4(),
            event_id=uuid4(),
            observed_at=observed,
            input=result.input,
            analysis=result,
        )
        store.stage(pending)
        mentions = {m.mention_id: m for m in result.mentions}
        registered_entities = set()
        for binding in policy.identities:
            if binding.source_id != approved_id:
                continue
            found = [
                entity
                for entity in result.entities
                if entity.entity_type == binding.entity_type
                and any(
                    result.input.text[
                        mentions[mid].source_span.start : mentions[mid].source_span.end
                    ] == binding.mention
                    for mid in entity.mention_ids
                )
            ]
            if len(found) != 1:
                raise ValueError("registry_endpoint_unverified")
            entity_id = found[0].entity_id
            registered_entities.add(entity_id)
            assertions.append(
                VerifiedIdentifier(
                    assertion_id=uuid4(),
                    entity=CrossInputEntityReference(
                        scope=scope,
                        operation_id=pending.operation_id,
                        input_id=result.input.input_id,
                        analysis_id=result.metadata.analysis_id,
                        entity_id=entity_id,
                        kind=(EntityEvidenceKind.CONFIRMED if prior else EntityEvidenceKind.PENDING),
                    ),
                    issuer=namespace.issuer,
                    namespace=namespace.namespace,
                    value=binding.registry_id,
                )
            )
        if policy.synthetic_name_identity:
            from security_engine.engines.classification.synthetic_types import checked_input
            checked = checked_input(result)
            if approved_id.startswith("synthetic-type-"):
                if checked is None or approved_id != f"synthetic-type-{checked.category}":
                    raise ValueError("category_claim_unverified")
                seen_assets = set()
                seen_operators = set()
                for claim in checked.claims:
                    # A conflicting operator invalidates the name-uniqueness assumption.
                    # Do not turn a name match into an identity assertion in that case.
                    if claim.operator is not None:
                        existing = owners.setdefault(claim.system, claim.operator)
                        if existing != claim.operator:
                            raise ValueError("ambiguous_synthetic_system_name")
                        # Verified source roles in this *synthetic* namespace may
                        # share an operator across distinct systems. The general
                        # identity resolver must not infer such authority from a
                        # name alone in other scopes.
                        if claim.operator_id is None or operator_namespace is None:
                            raise ValueError("missing_synthetic_operator")
                        if claim.operator_id not in seen_operators:
                            seen_operators.add(claim.operator_id)
                            assertions.append(VerifiedIdentifier(
                                assertion_id=uuid4(),
                                entity=CrossInputEntityReference(
                                    scope=scope, operation_id=pending.operation_id,
                                    input_id=result.input.input_id, analysis_id=result.metadata.analysis_id,
                                    entity_id=claim.operator_id,
                                    kind=(EntityEvidenceKind.CONFIRMED if prior else EntityEvidenceKind.PENDING)),
                                issuer=operator_namespace.issuer,
                                namespace=operator_namespace.namespace,
                                value=sha256(claim.operator.encode("utf-8")).hexdigest(),
                            ))
                    if claim.system_id in seen_assets:
                        continue
                    seen_assets.add(claim.system_id)
                    assertions.append(VerifiedIdentifier(
                        assertion_id=uuid4(),
                        entity=CrossInputEntityReference(
                            scope=scope, operation_id=pending.operation_id,
                            input_id=result.input.input_id, analysis_id=result.metadata.analysis_id,
                            entity_id=claim.system_id,
                            kind=EntityEvidenceKind.CONFIRMED if prior else EntityEvidenceKind.PENDING),
                        issuer=namespace.issuer, namespace=namespace.namespace,
                        value=sha256(claim.system.encode("utf-8")).hexdigest(),
                    ))
            elif checked is not None:
                # Never mix category evidence with unbound exact-text approvals.
                raise ValueError("unexpected_exact_claim_in_category_mode")
        required = policy.required_claims.get(approved_id)
        if required:
            # An extracted predicate alone is insufficient for a registered example:
            # the claim must involve the configured asset in its required argument role.
            def correct_endpoint(statement) -> bool:
                if not registered_entities:
                    return True  # The inference engine still checks cross-input identity.
                if required in ("operates", "responsible_for"):
                    return (
                        isinstance(statement.object, EntityReference)
                        and statement.object.entity_id in registered_entities
                    )
                return statement.subject.entity_id in registered_entities

            if not any(
                s.predicate == required
                and s.origin is StatementOrigin.EXTRACTED
                and s.polarity is StatementPolarity.POSITIVE
                and s.certainty is StatementCertainty.CERTAIN
                and not s.is_hypothetical
                and correct_endpoint(s)
                for s in result.statements
            ):
                raise ValueError("registered_claim_missing")
        if prior:
            if prior.analysis_id != str(result.metadata.analysis_id):
                raise ValueError("history_analysis_mismatch")
            token = store.snapshot(scope).token
            if token is None:
                raise ValueError("missing_graph_snapshot")
            store.record(
                ExposureEvent(
                    scope=scope,
                    operation_id=pending.operation_id,
                    event_id=UUID(prior.event_id),
                    observed_at=observed,
                    state=ExposureState.SENT_CONFIRMED,
                    actual_scope=scope,
                    actual_input=result.input,
                    actual_analysis=result,
                ),
                store.reserve(scope, pending.operation_id, token),
            )
        return pending

    try:
        if any(h.analysis is None or h.observed_at is None for h in history):
            return GraphReview("hold")
        for prior in sorted(history, key=lambda h: h.observed_at):
            stage(prior.analysis, prior.source_id, prior.observed_at, prior)
        pending = stage(current, source_id, now)
        authority = IdentityAuthoritySnapshot(
            scope=scope,
            revision=uuid4(),
            namespaces=((namespace, operator_namespace) if operator_namespace is not None else (namespace,)),
            assertions=tuple(assertions),
        )
        registry = RuleRegistry(
            version=DEFAULT_INFERENCE_REGISTRY.version,
            rules=tuple(
                rule for rule in DEFAULT_INFERENCE_REGISTRY.rules
                if rule.head_predicate in policy.restricted_predicates
            ),
        )
        engine = RuleInferenceEngine(KnowledgeGraphRetriever(store), registry=registry)
        result = engine.evaluate(scope, authority=authority, current=pending)
        hybrid_summary = risk_summary = None
        if semantic_client_factory is not None:
            hybrid_summary = {"status": "unavailable", "calls": 0}
            risk_summary = {"status": "not_assessed", "enforcement": "diagnostic_only"}
            try:
                async with semantic_client_factory() as client:
                    hybrid = HybridInferenceEngine(KnowledgeGraphRetriever(store), client,
                        registry=registry, limits=SemanticLimits(timeout_seconds=semantic_seconds))
                    assessed = await hybrid.evaluate(scope, authority=authority, current=pending)
                    valid = hybrid.is_current(assessed, authority=authority, current=pending)
                    hybrid_summary = {"status": "evaluated" if valid else "stale",
                        "coverage": assessed.coverage.value, "calls": assessed.metrics.calls,
                        "hypotheses": len(assessed.hypotheses), "matches": len(assessed.matches),
                        "counterevidence": len(assessed.counterevidence), "rejected": len(assessed.rejected),
                        "issues": [issue.value for issue in assessed.issues]}
                    if valid:
                        from .risk_review import assess_synthetic_risk
                        try:
                            risk_summary = assess_synthetic_risk(store, registry, hybrid, assessed,
                                                                   authority, pending, now)
                        except Exception:
                            risk_summary = {"status": "assessment_error", "enforcement": "diagnostic_only"}
            except Exception:
                # Semantic failure cannot relax an independently proven rule block.
                pass

        def complete(review):
            if policy.synthetic_name_identity:
                review = replace(review, identity_basis="synthetic_scope_unique_name_assumption")
            if hybrid_summary is not None:
                # The general semantic engine intentionally refuses to claim
                # novelty from identical input. Only the closed synthetic
                # receiver can distinguish a verified fresh retransmission.
                repeat_verified = (
                    not hypothetical_history
                    and review.status == "clear"
                    and review.coverage == "complete"
                    and hybrid_summary["status"] == "evaluated"
                    and hybrid_summary.get("coverage") == "partial"
                    and hybrid_summary.get("issues") == ["repeated_input"]
                    and hybrid_summary.get("calls") == 0
                    and not any(hybrid_summary.get(key) for key in
                                ("hypotheses", "matches", "counterevidence", "rejected"))
                    and not any(c.predicate in policy.restricted_predicates
                                for c in (*result.confirmed, *result.potential, *result.current))
                    and risk_summary is not None
                    and risk_summary.get("current") is True
                    and risk_summary.get("status") == "none_in_scope"
                    and risk_summary.get("coverage") == "complete"
                    and _verified_repeat(policy, scope, source_id, current, history)
                )
                if repeat_verified:
                    hybrid_summary["repeat_verified"] = True
                if review.status == "clear" and not repeat_verified and (
                    hybrid_summary["status"] != "evaluated"
                    or hybrid_summary.get("coverage") != "complete"
                    or hybrid_summary.get("hypotheses")
                    or hybrid_summary.get("counterevidence")
                    or hybrid_summary.get("rejected")
                ):
                    review = replace(review, status="hold")
                return replace(review, hybrid=hybrid_summary, risk=risk_summary)
            return review
        if not engine.is_current(result, authority=authority, current=pending):
            return GraphReview("hold")
        detected = [
            c for c in result.confirmed
            if c.predicate in policy.restricted_predicates
            and c.novelty is InferenceNovelty.NEW_COMBINATION
        ]
        # Recover the exact historical claim witnesses from the proof DAG.
        matched_ids = set()
        for conclusion in detected:
            todo, seen = list(conclusion.proof_roots), set()
            while todo:
                index = todo.pop()
                if index in seen:
                    continue
                seen.add(index)
                node = result.proof.nodes[index]
                if node.claim and node.claim.source.kind is EntityEvidenceKind.CONFIRMED:
                    matched_ids.add(str(node.claim.source.analysis_id))
                todo.extend(node.children)
        matched = tuple(h for h in history if h.analysis_id in matched_ids)
        coverage = result.coverage.value
        if detected and matched:
            return complete(GraphReview(
                "block", matched, tuple(sorted({c.predicate for c in detected})), coverage
            ))
        # A protected conclusion already in the current body must not escape merely
        # because it does not qualify as cross-input novelty.
        current_predicates = {
            c.predicate for c in result.current if c.predicate in policy.restricted_predicates
        }
        if current_predicates:
            return complete(GraphReview("block", predicates=tuple(sorted(current_predicates)), coverage=coverage))
        if (
            result.coverage is not CoverageStatus.COMPLETE
            or detected
            or any(c.predicate in policy.restricted_predicates for c in result.potential)
            or any(
                c.predicate in policy.restricted_predicates
                and c.novelty is InferenceNovelty.UNDETERMINED
                for c in result.confirmed
            )
        ):
            return complete(GraphReview("hold", coverage=coverage))
        return complete(GraphReview("clear", coverage=coverage))
    except Exception:
        # Do not log raw claims or fail open when replay/authority is incomplete.
        return GraphReview("hold")


def review_graph(policy, scope, source_id, current, history, now, *, semantic_client_factory=None,
                 semantic_seconds=90.0):
    return asyncio.run(_review_graph(policy, scope, source_id, current, history, now,
        semantic_client_factory=semantic_client_factory, semantic_seconds=semantic_seconds))


async def review_hypothetical_exposures(policy, scope, source_id, current, history, now, *, semantic_client_factory=None, semantic_seconds=90.0):
    """Evaluate an isolated synthetic scenario assuming every recorded release arrived.

    Internal graph nodes represent hypothetical facts, not actual external receipts.
    Never persist them as verified transmissions or apply the closed-receiver repeat exemption.
    """
    return await _review_graph(policy, scope, source_id, current, history, now,
        semantic_client_factory=semantic_client_factory, semantic_seconds=semantic_seconds,
        hypothetical_history=True)
