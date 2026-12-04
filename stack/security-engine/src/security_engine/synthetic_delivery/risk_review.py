"""Opt-in synthetic risk assessment over exact verified local evidence.

The existing Phase 6.7 synthetic policy is an evaluation fixture, not an
institutional approval. Its assessment is diagnostic; the closed delivery
policy remains the enforcement authority. Do not invent impact or join evidence.
"""
from datetime import timedelta
from uuid import uuid4

from security_engine.core.models import StatementOrigin
from security_engine.engines.aggregation.risk.engine import RiskEngine
from security_engine.engines.aggregation.risk.ledger import (
    ExtentAttestation, InMemorySyntheticLedger, RouteMapping, selected_content_digest,
)
from security_engine.engines.aggregation.risk.models import (
    AccessKind, AccessVisibility, AssetReference, AuthorityGrant, AuthorityRole,
    ClassificationBasis, ClassificationEvidence, ExposureOccurrence, ExtentBinding,
    ExtentKind, InformationExtent, OccurrenceKind, OfficialBasisReference,
    OfficialProvision, RecipientAccessEvidence, RecipientBoundary, SecurityGrade,
    ValidityWindow, VersionReference, text_digest,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_BUSINESS, SYNTHETIC_IMPACT_STANDARD, synthetic_policy,
)
from security_engine.engines.classification.synthetic import SyntheticClassificationIssuer


def assess_synthetic_risk(store, registry, hybrid, result, authority, pending, now):
    """Use the existing RiskEngine, binding only facts established by the closed receiver."""
    candidate = synthetic_policy()
    rule_ids = {rule.rule_id for rule in registry.rules}
    rules = tuple(rule for rule in candidate.rules if rule.proof.rule_id in rule_ids)
    if not rules:
        return {"status": "policy_unavailable", "current": False, "enforcement": "diagnostic_only"}
    boundary = RecipientBoundary(scope=pending.scope, route=VersionReference(
        identifier=pending.input.context.destination_id, version=1))
    scope = boundary.policy_scope(SYNTHETIC_BUSINESS)
    # One ephemeral synthetic assessment; no production authority is implied.
    validity = ValidityWindow(starts_at=now-timedelta(seconds=1), ends_at=now+timedelta(minutes=5))
    policy = candidate.model_copy(update={"scope": scope, "validity": validity, "rules": rules})
    roles = (AuthorityRole.MAP_ROUTE, AuthorityRole.ISSUE_POLICY, AuthorityRole.APPROVE_POLICY,
             AuthorityRole.BIND_EXTENT, AuthorityRole.CLASSIFY, AuthorityRole.ATTEST_ACCESS)
    grants = {role: AuthorityGrant(grant_id=uuid4(), issuer_id=f"local-fixture-{role.value}",
                                  role=role, scope=scope, validity=validity) for role in roles}
    ledger, keys = InMemorySyntheticLedger.bootstrap(
        store, grants.values(), clock=lambda: now, proof_registry=registry,
        impact_standards=(SYNTHETIC_IMPACT_STANDARD,))
    def key(role):
        return keys[grants[role].grant_id]
    ledger.issue(key(AuthorityRole.MAP_ROUTE), RouteMapping(
        business=SYNTHETIC_BUSINESS, boundary=boundary, validity=validity))
    published = ledger.issue(key(AuthorityRole.ISSUE_POLICY), policy)
    ledger.approve_policy(key(AuthorityRole.APPROVE_POLICY), published.issuance.reference)
    issuer = SyntheticClassificationIssuer(ledger, binding_credential=key(AuthorityRole.BIND_EXTENT),
                                            classification_credential=key(AuthorityRole.CLASSIFY))

    def bind(occurrence, analysis, observed):
        asset = AssetReference(asset=VersionReference(identifier=f"local-input-{analysis.input.input_id}", version=1),
                               content_digest=text_digest(analysis.input.text))
        for statement in analysis.statements:
            if statement.origin is not StatementOrigin.EXTRACTED:
                continue
            extent = InformationExtent(asset=asset, kind=ExtentKind.CLAIM,
                                       statement_id=statement.statement_id, spans=statement.source_spans,
                                       content_digest=selected_content_digest(analysis.input, statement.source_spans))
            binding = ExtentBinding(occurrence=occurrence, extent=extent)
            issuer.bind_extent(ExtentAttestation(scope=scope, binding=binding, validity=validity), pending=pending)
            # The caller already independently verified the exact public-approved body.
            # Its extracted subranges inherit that synthetic O approval, not an LLM grade.
            issuer.issue(ClassificationEvidence(extent=extent, scope=scope, lineage_id=uuid4(), revision=1,
                grade=SecurityGrade.OPEN, basis=ClassificationBasis(
                    official=OfficialBasisReference(provision=OfficialProvision.CLASSIFICATION_O),
                    institution_criterion="synthetic-open", decision_id=f"local-approved-{analysis.metadata.analysis_id}"),
                classification_policy=policy.classification_policies[0], validity=validity, occurrence=occurrence))
            current = occurrence.kind is OccurrenceKind.CURRENT
            ledger.issue(key(AuthorityRole.ATTEST_ACCESS), RecipientAccessEvidence(
                business=SYNTHETIC_BUSINESS, boundary=boundary, extent=extent, occurrence=occurrence,
                kind=AccessKind.CURRENT_ASSUMPTION if current else AccessKind.RETENTION,
                visibility=AccessVisibility.AVAILABLE, source="closed-receiver-fixture", observed_at=observed,
                validity=validity, freshness_seconds=policy.retention_seconds))
    history = store.snapshot(pending.scope).confirmed
    if (pending.analysis is None or any(item.analysis is None for item in history)
            or sum(len(item.analysis.statements) for item in history) + len(pending.analysis.statements) > 128):
        return {"status": "evidence_limit_or_missing", "current": False, "enforcement": "diagnostic_only"}
    for item in history:
        receipt = item.receipt
        if item.analysis is None:
            raise ValueError("missing confirmed analysis")
        bind(ExposureOccurrence(kind=OccurrenceKind.CONFIRMED, scope=receipt.scope,
             operation_id=receipt.operation_id, event_id=receipt.event_id, input_id=item.input.input_id,
             analysis_id=item.analysis.metadata.analysis_id), item.analysis, receipt.observed_at)
    bind(ExposureOccurrence(kind=OccurrenceKind.CURRENT, scope=pending.scope, operation_id=pending.operation_id,
         event_id=pending.event_id, input_id=pending.input.input_id, analysis_id=pending.analysis.metadata.analysis_id),
         pending.analysis, pending.observed_at)
    engine = RiskEngine(hybrid, ledger, context_provider=lambda _: (authority, ()))
    assessment = engine.assess(result, business=SYNTHETIC_BUSINESS, current=pending)
    return {"status": assessment.risk.value, "coverage": assessment.coverage.value,
            "current": engine.is_current(assessment, current=pending),
            "policy_basis": "phase67_synthetic_fixture", "enforcement": "diagnostic_only",
            "findings": len(assessment.findings), "classified_extents": len(assessment.classifications),
            "required_gaps": sorted({gap.check.value for gap in assessment.gaps if gap.required})}
