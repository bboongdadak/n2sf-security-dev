from copy import copy
from dataclasses import dataclass
from datetime import timedelta
from threading import Barrier, Thread
from uuid import uuid4

import pytest
from pydantic import ValidationError

from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    CoverageStatus,
    Entity,
    EntityReference,
    ExposureEvent,
    ExposureState,
    InputContext,
    InputData,
    InputDirection,
    LiteralDatatype,
    LiteralValue,
    PendingExposure,
    SourceSpan,
    Statement,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
)
from security_engine.engines.aggregation.risk.ledger import (
    AuxiliaryAssetAttestation,
    EvidenceVerificationError,
    ExtentAttestation,
    InMemorySyntheticLedger,
    IssuerCredential,
    LedgerRecord,
    OperationalEvidenceBoundary,
    RouteMapping,
    VerificationSnapshot,
    selected_content_digest,
)
from security_engine.engines.aggregation.risk.models import (
    AccessKind,
    AccessStatus,
    AccessVisibility,
    AssetReference,
    AuthorityGrant,
    AuthorityRole,
    CheckStatus,
    ClassificationBasis,
    ClassificationCheck,
    ClassificationEvidence,
    ClassificationEvidenceStatus,
    CombinationOutputReference,
    ExposureOccurrence,
    ExtentBinding,
    ExtentKind,
    ImpactAxis,
    ImpactComparison,
    ImpactContext,
    ImpactEvidence,
    ImpactFact,
    ImpactFactKind,
    InformationExtent,
    InspectionGap,
    MandatoryCheck,
    OccurrenceKind,
    OfficialBasisReference,
    OfficialProvision,
    OptionalCheck,
    RecipientAccessEvidence,
    RiskAssessmentResult,
    SecurityGrade,
    TrustDomain,
    ValidityWindow,
    VersionReference,
    text_digest,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_BOUNDARY as BOUNDARY,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_BUSINESS as BUSINESS,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_CLASSIFICATION_POLICY as CLASSIFICATION_POLICY,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_IMPACT_STANDARD as STANDARD,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_SCOPE as SCOPE,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_VALIDITY as VALIDITY,
)
from security_engine.engines.aggregation.risk.synthetic import synthetic_policy
from security_engine.storage.evidence import InMemoryEvidenceStore

POLICY_SCOPE = BOUNDARY.policy_scope(BUSINESS)
OPEN = SecurityGrade.OPEN
SENSITIVE = SecurityGrade.SENSITIVE
CONFIDENTIAL = SecurityGrade.CONFIDENTIAL
Status = ClassificationEvidenceStatus

GRADES = {
    OPEN: (OfficialProvision.CLASSIFICATION_O, "synthetic-open"),
    SENSITIVE: (OfficialProvision.CLASSIFICATION_S, "synthetic-sensitive"),
    CONFIDENTIAL: (OfficialProvision.CLASSIFICATION_C, "synthetic-confidential"),
}
OTHER_UNIT = STANDARD.model_copy(update={"unit_id": "synthetic-other-unit"})
OTHER_STANDARD_VERSION = STANDARD.model_copy(
    update={"comparator": STANDARD.comparator.model_copy(update={"version": 2})},
)


@dataclass
class Clock:
    now = VALIDITY.starts_at

    def __call__(self):
        return self.now


class Scenario:
    def __init__(self, store=None, *, extra_grants=(), clock=None):
        self.clock = clock if clock is not None else Clock()
        self.store = (
            store
            if store is not None
            else InMemoryEvidenceStore(
                initial_history_known_empty=True,
            )
        )
        self.grants = {
            role: AuthorityGrant(
                grant_id=uuid4(),
                issuer_id=f"synthetic-{role}",
                role=role,
                scope=POLICY_SCOPE,
                validity=VALIDITY,
                may_delegate=True,
            )
            for role in AuthorityRole
        }
        self.ledger, self.credentials = InMemorySyntheticLedger.bootstrap(
            self.store,
            (*self.grants.values(), *extra_grants),
            clock=self.clock,
            impact_standards=(STANDARD, OTHER_UNIT, OTHER_STANDARD_VERSION),
        )

    def credential(self, role):
        return self.credentials[self.grants[role].grant_id]

    def configure(self):
        policy = self.ledger.issue(self.credential(AuthorityRole.ISSUE_POLICY), synthetic_policy())
        self.ledger.approve_policy(
            self.credential(AuthorityRole.APPROVE_POLICY),
            policy.issuance.reference,
        )
        self.ledger.issue(
            self.credential(AuthorityRole.MAP_ROUTE),
            RouteMapping(business=BUSINESS, boundary=BOUNDARY, validity=VALIDITY),
        )
        return policy

    def pending(self, **kwargs):
        pending = make_pending(self.clock.now, **kwargs)
        self.store.stage(pending)
        return pending

    def bind(self, binding, *, pending=None):
        return self.ledger.bind_extent(
            self.credential(AuthorityRole.BIND_EXTENT),
            ExtentAttestation(scope=POLICY_SCOPE, binding=binding, validity=VALIDITY),
            pending=pending,
        )

    def classify(self, binding, grade=OPEN, **kwargs):
        return self.ledger.issue(
            self.credential(AuthorityRole.CLASSIFY),
            classification(binding, grade, **kwargs),
        )

    def pin(self, pending):
        return self.ledger.pin(BUSINESS, pending)

    def access(self, binding, **kwargs):
        return self.ledger.issue(
            self.credential(AuthorityRole.ATTEST_ACCESS),
            access_evidence(binding, observed_at=self.clock.now, **kwargs),
        )


def make_pending(now, *, analysis=None, scope=SCOPE):
    if analysis is None:
        source = InputData(
            input_id=uuid4(),
            context=InputContext(
                request_id=uuid4(),
                direction=InputDirection.INPUT,
                organization_id=scope.organization_id,
                principal_id=scope.principal_id,
                session_id=scope.session_id,
                destination_id=BOUNDARY.route.identifier,
            ),
            text="합성 A🙂 자료 e\u0301",
        )
        entity = Entity(entity_id=uuid4(), entity_type="synthetic_asset")
        statement = Statement(
            statement_id=uuid4(),
            subject=EntityReference(entity_id=entity.entity_id),
            predicate="synthetic_fact",
            object=LiteralValue(datatype=LiteralDatatype.STRING, value="합성 자료"),
            polarity=StatementPolarity.POSITIVE,
            certainty=StatementCertainty.CERTAIN,
            is_hypothetical=False,
            origin=StatementOrigin.EXTRACTED,
            source_spans=(
                SourceSpan(input_id=source.input_id, start=0, end=2),
                SourceSpan(input_id=source.input_id, start=3, end=5),
            ),
        )
        analysis = AnalysisResult(
            input=source,
            metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic-test"),
            status=AnalysisStatus.SUCCESS,
            entities=(entity,),
            statements=(statement,),
        )
    return PendingExposure(
        event_id=uuid4(),
        operation_id=uuid4(),
        scope=scope,
        observed_at=now,
        input=analysis.input,
        analysis=analysis,
    )


def confirmed(store, pending):
    owner = store.reserve(
        pending.scope,
        pending.operation_id,
        store.snapshot(pending.scope).token,
    )
    receipt = store.record(
        ExposureEvent(
            event_id=uuid4(),
            operation_id=pending.operation_id,
            scope=pending.scope,
            observed_at=pending.observed_at,
            state=ExposureState.SENT_CONFIRMED,
            actual_scope=pending.scope,
            actual_input=pending.input,
            actual_analysis=pending.analysis,
        ),
        owner,
    )
    return ExposureOccurrence(
        kind=OccurrenceKind.CONFIRMED,
        scope=receipt.scope,
        operation_id=receipt.operation_id,
        event_id=receipt.event_id,
        input_id=receipt.actual_input_id,
        analysis_id=receipt.actual_analysis_id,
    )


def make_binding(pending, *, kind=ExtentKind.WHOLE, occurrence=None, asset=None):
    occurrence = occurrence or ExposureOccurrence(
        kind=OccurrenceKind.CURRENT,
        scope=pending.scope,
        operation_id=pending.operation_id,
        event_id=pending.event_id,
        input_id=pending.input.input_id,
        analysis_id=pending.analysis.metadata.analysis_id,
    )
    source = pending.input
    asset = asset or AssetReference(
        asset=VersionReference(identifier=f"synthetic-{source.input_id}", version=1),
        content_digest=text_digest(source.text),
    )
    statement = pending.analysis.statements[0]
    spans = {
        ExtentKind.WHOLE: (),
        ExtentKind.CLAIM: statement.source_spans,
        ExtentKind.FIELD: (statement.source_spans[-1],),
        ExtentKind.SPAN: (statement.source_spans[-1],),
    }[kind]
    return ExtentBinding(
        occurrence=occurrence,
        extent=InformationExtent(
            asset=asset,
            kind=kind,
            content_digest=asset.content_digest
            if not spans
            else selected_content_digest(source, spans),
            field_path=("synthetic-training-record", "team") if kind is ExtentKind.FIELD else (),
            statement_id=statement.statement_id if kind is ExtentKind.CLAIM else None,
            spans=spans,
        ),
    )


def classification(binding, grade, *, validity=VALIDITY, lineage=None, previous=None, **kwargs):
    provision, criterion = GRADES[grade]
    return ClassificationEvidence(
        extent=binding.extent,
        scope=kwargs.pop("scope", POLICY_SCOPE),
        lineage_id=lineage or uuid4(),
        revision=1 if previous is None else previous.value.revision + 1,
        supersedes=None if previous is None else previous.issuance.reference,
        grade=grade,
        basis=ClassificationBasis(
            official=OfficialBasisReference(provision=provision),
            institution_criterion=criterion,
            decision_id=f"synthetic-{uuid4()}",
        ),
        classification_policy=kwargs.pop("classification_policy", CLASSIFICATION_POLICY),
        validity=validity,
        **kwargs,
    )


def access_evidence(
    binding,
    *,
    observed_at,
    kind=AccessKind.RETENTION,
    visibility=AccessVisibility.AVAILABLE,
    occurrence=True,
    business=BUSINESS,
    boundary=BOUNDARY,
    freshness_seconds=3600,
):
    return RecipientAccessEvidence(
        business=business,
        boundary=boundary,
        extent=binding.extent,
        occurrence=binding.occurrence if occurrence else None,
        kind=kind,
        visibility=visibility,
        means=("synthetic-join-key",) if visibility is AccessVisibility.AVAILABLE else (),
        source="synthetic-access-source",
        observed_at=observed_at,
        validity=VALIDITY,
        freshness_seconds=freshness_seconds,
    )


@pytest.fixture
def scenario():
    scenario = Scenario()
    scenario.configure()
    return scenario


@pytest.mark.parametrize("grade", (OPEN, SENSITIVE, CONFIDENTIAL))
def test_exact_grade(scenario, grade):
    pending = scenario.pending()
    binding = make_binding(pending, kind=ExtentKind.CLAIM)
    scenario.bind(binding, pending=pending)
    evidence = scenario.classify(binding, grade)
    snapshot = scenario.pin(pending)
    check = scenario.ledger.classify(snapshot, binding)
    assert check.status is Status.VERIFIED
    assert check.grade is grade
    assert check.evidence == (evidence.issuance.reference,)
    assert scenario.ledger.is_current(check, snapshot=snapshot)


def test_missing_unbound_and_whole_grade_cannot_apply_to_part(scenario):
    pending = scenario.pending()
    whole = make_binding(pending)
    field = make_binding(pending, kind=ExtentKind.FIELD)
    scenario.bind(whole, pending=pending)
    scenario.classify(whole)
    snapshot = scenario.pin(pending)
    unbound = scenario.ledger.classify(snapshot, field)
    assert (unbound.status, unbound.grade) == (Status.UNVERIFIED, None)

    scenario.bind(field, pending=pending)
    assert not scenario.ledger.is_current(snapshot)
    missing = scenario.ledger.classify(scenario.pin(pending), field)
    assert (missing.status, missing.grade) == (Status.MISSING, None)
    scenario.classify(field, SENSITIVE)
    assert scenario.ledger.classify(scenario.pin(pending), field).grade is SENSITIVE


def test_exact_span_and_original_claim_cannot_be_replaced_by_a_forged_selector(scenario):
    pending = scenario.pending()
    claim = make_binding(pending, kind=ExtentKind.CLAIM)
    wrong_id = claim.extent.model_copy(update={"statement_id": uuid4()})
    wrong_digest = claim.extent.model_copy(update={"content_digest": "0" * 64})
    wrong_range = claim.extent.model_copy(update={"spans": claim.extent.spans[1:]})
    too_long = make_binding(pending, kind=ExtentKind.SPAN).extent.model_copy(
        update={"spans": (SourceSpan(input_id=pending.input.input_id, start=0, end=99),)},
    )
    for extent in (wrong_id, wrong_digest, wrong_range, too_long):
        with pytest.raises(EvidenceVerificationError, match="exact occurrence"):
            scenario.bind(
                ExtentBinding(extent=extent, occurrence=claim.occurrence), pending=pending
            )
    scenario.bind(claim, pending=pending)
    field = make_binding(pending, kind=ExtentKind.FIELD)
    scenario.bind(field, pending=pending)
    renamed = field.extent.model_copy(update={"field_path": ("synthetic-aliased-field",)})
    with pytest.raises(EvidenceVerificationError, match="alias"):
        scenario.bind(ExtentBinding(extent=renamed, occurrence=field.occurrence), pending=pending)


def test_untrusted_or_unentitled_issuer_cannot_issue_or_preempt_asset(scenario):
    pending = scenario.pending()
    binding = make_binding(pending)
    draft = classification(binding, OPEN)
    with pytest.raises(EvidenceVerificationError, match="credential"):
        scenario.ledger.issue(IssuerCredential(), draft)
    with pytest.raises(EvidenceVerificationError, match="credential"):
        scenario.ledger.issue(copy(scenario.credential(AuthorityRole.CLASSIFY)), draft)
    with pytest.raises(EvidenceVerificationError, match="authorized"):
        scenario.ledger.issue(scenario.credential(AuthorityRole.ISSUE_POLICY), draft)
    false_asset = binding.extent.asset.model_copy(update={"content_digest": "0" * 64})
    false_extent = binding.extent.model_copy(
        update={"asset": false_asset, "content_digest": false_asset.content_digest},
    )
    forged = ExtentBinding(extent=false_extent, occurrence=binding.occurrence)
    with pytest.raises(EvidenceVerificationError, match="asset authority"):
        scenario.classify(forged)
    scenario.bind(binding, pending=pending)
    with pytest.raises(EvidenceVerificationError, match="different content"):
        scenario.classify(forged)
    scenario.classify(binding)


def test_delegation_scope_and_expiration_are_checked_at_issue_and_consumption(scenario):
    pending = scenario.pending()
    binding = make_binding(pending)
    scenario.bind(binding, pending=pending)
    root = scenario.grants[AuthorityRole.CLASSIFY]
    parent = scenario.credential(AuthorityRole.CLASSIFY)
    ends = scenario.clock.now + timedelta(seconds=10)
    child = AuthorityGrant(
        grant_id=uuid4(),
        issuer_id="synthetic-delegate",
        role=AuthorityRole.CLASSIFY,
        scope=root.scope,
        parent_id=root.grant_id,
        asset=binding.extent.asset,
        validity=ValidityWindow(starts_at=scenario.clock.now, ends_at=ends),
    )
    for overreach in (
        child.model_copy(update={"role": AuthorityRole.BIND_EXTENT}),
        child.model_copy(
            update={"scope": root.scope.model_copy(update={"route_id": "other-route"})}
        ),
        child.model_copy(
            update={
                "validity": ValidityWindow(
                    starts_at=root.validity.starts_at,
                    ends_at=root.validity.ends_at + timedelta(seconds=1),
                )
            }
        ),
    ):
        with pytest.raises(EvidenceVerificationError, match="delegation"):
            scenario.ledger.delegate(parent, overreach)
    credential = scenario.ledger.delegate(parent, child)
    other_pending = scenario.pending()
    other = make_binding(other_pending)
    scenario.bind(other, pending=other_pending)
    with pytest.raises(EvidenceVerificationError, match="authorized"):
        scenario.ledger.issue(credential, classification(other, CONFIDENTIAL))
    scenario.ledger.issue(credential, classification(binding, SENSITIVE))
    snap = scenario.pin(pending)
    assert snap.expires_at == ends
    assert scenario.ledger.classify(snap, binding).grade is SENSITIVE
    scenario.clock.now = ends
    assert not scenario.ledger.is_current(snap)
    at_end = scenario.ledger.classify(scenario.pin(pending), binding)
    assert (at_end.status, at_end.grade) == (Status.EXPIRED, None)
    with pytest.raises(EvidenceVerificationError, match="authorized"):
        scenario.ledger.issue(credential, classification(binding, OPEN))


def test_child_cannot_outlive_revoked_parent(scenario):
    pending = scenario.pending()
    binding = make_binding(pending)
    scenario.bind(binding, pending=pending)
    parent = scenario.grants[AuthorityRole.CLASSIFY]
    assert parent.may_delegate
    child = parent.model_copy(
        update={"grant_id": uuid4(), "issuer_id": "synthetic-child", "parent_id": parent.grant_id},
    )
    credential = scenario.ledger.delegate(scenario.credential(AuthorityRole.CLASSIFY), child)
    scenario.ledger.issue(credential, classification(binding, SENSITIVE))
    snapshot = scenario.pin(pending)
    check = scenario.ledger.classify(snapshot, binding)
    scenario.ledger.revoke_grant(scenario.credential(AuthorityRole.CLASSIFY), parent.grant_id)
    assert not scenario.ledger.is_current(check, snapshot=snapshot)
    result = scenario.ledger.classify(scenario.pin(pending), binding)
    assert result.status is Status.REVOKED
    with pytest.raises(EvidenceVerificationError, match="authorized"):
        scenario.ledger.issue(credential, classification(binding, SENSITIVE))


def test_explicit_policy_activation_version_and_time_boundaries(scenario):
    issue = scenario.credential(AuthorityRole.ISSUE_POLICY)
    approve = scenario.credential(AuthorityRole.APPROVE_POLICY)
    pending = scenario.pending()
    original = scenario.pin(pending)
    old_ref = original.policy.issuance.reference
    start = scenario.clock.now + timedelta(seconds=10)
    end = start + timedelta(seconds=10)
    v2 = synthetic_policy().model_copy(
        update={
            "policy": VersionReference(identifier="synthetic-v1", version=2),
            "validity": ValidityWindow(starts_at=start, ends_at=end),
        },
    )
    new = scenario.ledger.issue(issue, v2)
    with pytest.raises(EvidenceVerificationError, match="rollback"):
        scenario.ledger.issue(issue, synthetic_policy())
    with pytest.raises(EvidenceVerificationError, match="rewrite"):
        scenario.ledger.issue(issue, v2.model_copy(update={"observation_seconds": 11}))
    with pytest.raises(EvidenceVerificationError, match="activation"):
        scenario.ledger.approve_policy(approve, old_ref)
    with pytest.raises(EvidenceVerificationError, match="activation"):
        scenario.ledger.approve_policy(approve, new.issuance.reference)
    assert not scenario.ledger.is_current(original)
    before = scenario.pin(pending)
    assert before.policy.issuance.reference == old_ref
    assert before.expires_at == start
    scenario.clock.now = start
    with pytest.raises(EvidenceVerificationError, match="authorized"):
        scenario.ledger.approve_policy(issue, new.issuance.reference)
    scenario.ledger.approve_policy(approve, new.issuance.reference)
    current = scenario.pin(pending)
    assert current.policy.issuance.reference == new.issuance.reference
    assert current.expires_at == end
    scenario.clock.now = end
    assert not scenario.ledger.is_current(current)
    with pytest.raises(EvidenceVerificationError, match="approved applicable policy"):
        scenario.pin(pending)


def test_policy_rules_validate_official_reason_registered_proof_and_conflicts(scenario):
    policy = synthetic_policy()
    issue = scenario.credential(AuthorityRole.ISSUE_POLICY)
    linked, same, unchanged = policy.rules
    assert linked.reason.provision != same.reason.provision
    assert unchanged.target_grade is None
    overlap = linked.model_copy(update={"rule": VersionReference(identifier="overlap", version=1)})
    with pytest.raises(ValidationError, match="overlapping rules"):
        scenario.ledger.issue(issue, policy.model_copy(update={"rules": (*policy.rules, overlap)}))
    invalid_clause = linked.model_copy(update={"reason": same.reason})
    with pytest.raises(ValidationError, match="comparison"):
        scenario.ledger.issue(issue, policy.model_copy(update={"rules": (invalid_clause,)}))
    bad_proof = linked.proof.model_copy(update={"registry_version": "unknown"})
    unrelated_id = VersionReference(identifier="synthetic-different-policy", version=1)
    with pytest.raises(EvidenceVerificationError, match="unregistered proof"):
        scenario.ledger.issue(
            issue,
            policy.model_copy(
                update={
                    "policy": unrelated_id,
                    "rules": (linked.model_copy(update={"proof": bad_proof}),),
                }
            ),
        )
    foreign = scenario.ledger.issue(issue, policy.model_copy(update={"policy": unrelated_id}))
    with pytest.raises(EvidenceVerificationError, match="overlap"):
        scenario.ledger.approve_policy(
            scenario.credential(AuthorityRole.APPROVE_POLICY),
            foreign.issuance.reference,
        )


def test_classification_window_policy_compatibility_correction_and_conflict(scenario):
    pending = scenario.pending()
    binding = make_binding(pending)
    scenario.bind(binding, pending=pending)
    incompatible = CLASSIFICATION_POLICY.model_copy(update={"version": 2})
    scenario.classify(binding, CONFIDENTIAL, classification_policy=incompatible)
    assert scenario.ledger.classify(scenario.pin(pending), binding).status is Status.UNVERIFIED

    lineage = uuid4()
    original = scenario.classify(binding, OPEN, lineage=lineage)
    future = scenario.clock.now + timedelta(seconds=10)
    expiry = future + timedelta(seconds=10)
    correction = scenario.classify(
        binding,
        SENSITIVE,
        lineage=lineage,
        previous=original,
        validity=ValidityWindow(starts_at=future, ends_at=expiry),
    )
    before_effect = scenario.pin(pending)
    assert scenario.ledger.classify(before_effect, binding).grade is OPEN
    assert before_effect.expires_at == future
    scenario.clock.now = future
    assert not scenario.ledger.is_current(before_effect)
    assert scenario.ledger.classify(scenario.pin(pending), binding).grade is SENSITIVE

    conflict = scenario.classify(binding, CONFIDENTIAL)
    result = scenario.ledger.classify(scenario.pin(pending), binding)
    assert (result.status, result.grade) == (Status.CONFLICT, None)
    assert set(result.evidence) == {correction.issuance.reference, conflict.issuance.reference}
    scenario.ledger.revoke(scenario.credential(AuthorityRole.CLASSIFY), conflict.issuance.reference)
    assert scenario.ledger.classify(scenario.pin(pending), binding).grade is SENSITIVE
    scenario.clock.now = expiry
    result = scenario.ledger.classify(scenario.pin(pending), binding)
    assert result.grade is None
    scenario.ledger.revoke(
        scenario.credential(AuthorityRole.CLASSIFY), correction.issuance.reference
    )
    result = scenario.ledger.classify(scenario.pin(pending), binding)
    assert (result.status, result.grade) == (Status.REVOKED, None)


def test_correction_cannot_change_extent_or_authority_lineage(scenario):
    pending = scenario.pending()
    whole = make_binding(pending)
    part = make_binding(pending, kind=ExtentKind.CLAIM)
    for binding in (whole, part):
        scenario.bind(binding, pending=pending)
    lineage = uuid4()
    original = scenario.classify(whole, OPEN, lineage=lineage)
    with pytest.raises(EvidenceVerificationError, match="exact lineage"):
        scenario.classify(part, SENSITIVE, lineage=lineage, previous=original)
    wrong_ref = original.issuance.reference.model_copy(update={"digest": "0" * 64})
    fabricated = original.model_copy(
        update={
            "issuance": original.issuance.model_copy(update={"reference": wrong_ref}),
        }
    )
    with pytest.raises(EvidenceVerificationError, match="exact lineage"):
        scenario.classify(whole, SENSITIVE, lineage=lineage, previous=fabricated)


def test_institution_function_and_recipient_boundary_are_exact(scenario):
    pending = scenario.pending()
    binding = make_binding(pending)
    scenario.bind(binding, pending=pending)
    for changes in (
        {"institution_id": "synthetic-other-institution"},
        {"business": BUSINESS.model_copy(update={"function_id": "synthetic.other"})},
        {"recipient_scope_id": "synthetic-other-recipient"},
    ):
        with pytest.raises(EvidenceVerificationError, match="authorized"):
            scenario.classify(binding, OPEN, scope=POLICY_SCOPE.model_copy(update=changes))
    with pytest.raises(EvidenceVerificationError, match="trusted route"):
        scenario.ledger.pin(BUSINESS.model_copy(update={"function_id": "synthetic.other"}), pending)
    different_scope = SCOPE.model_copy(update={"session_id": "synthetic-other-session"})
    foreign = scenario.pending(scope=different_scope)
    with pytest.raises(EvidenceVerificationError, match="trusted route"):
        scenario.pin(foreign)
    result = scenario.ledger.classify(scenario.pin(pending), make_binding(foreign))
    assert (result.status, result.grade) == (Status.OUT_OF_SCOPE, None)


def test_repeated_sources_share_logical_identity_but_access_uses_actual_occurrence(scenario):
    first = scenario.pending()
    first_binding = make_binding(first, occurrence=confirmed(scenario.store, first))
    second = scenario.pending(analysis=first.analysis)
    second_binding = make_binding(second, occurrence=confirmed(scenario.store, second))
    current = scenario.pending()
    assert first_binding.original_key == second_binding.original_key
    assert first_binding.occurrence != second_binding.occurrence
    scenario.bind(first_binding)
    scenario.bind(second_binding)
    scenario.classify(first_binding)
    scenario.access(first_binding)
    view = scenario.pin(current)
    for binding in (first_binding, second_binding):
        assert scenario.ledger.classify(view, binding).grade is OPEN
    for binding, status in (
        (first_binding, AccessStatus.VERIFIED),
        (second_binding, AccessStatus.UNKNOWN),
    ):
        access = scenario.ledger.recipient_access(
            view, binding.extent, occurrence=binding.occurrence
        )
        assert access.status == status
    fake = second_binding.occurrence.model_copy(
        update={"event_id": first_binding.occurrence.event_id}
    )
    assert (
        scenario.ledger.classify(
            view, ExtentBinding(extent=second_binding.extent, occurrence=fake)
        ).status
        is Status.OUT_OF_SCOPE
    )


def test_authority_only_key_is_distinct_from_recipient_visible_access(scenario):
    historic = scenario.pending()
    binding = make_binding(historic, occurrence=confirmed(scenario.store, historic))
    scenario.bind(binding)
    current = scenario.pending()
    scenario.access(binding, kind=AccessKind.JOIN_KEY, visibility=AccessVisibility.AUTHORITY_ONLY)
    scenario.access(binding, kind=AccessKind.CONFIRMED_EXPOSURE)
    check = scenario.ledger.recipient_access(
        scenario.pin(current),
        binding.extent,
        occurrence=binding.occurrence,
    )
    assert check.status is AccessStatus.CONDITIONAL
    assert len(check.visible_evidence) == 1
    visible = scenario.access(binding, kind=AccessKind.JOIN_KEY)
    assert (
        scenario.ledger.recipient_access(
            scenario.pin(current),
            binding.extent,
            occurrence=binding.occurrence,
        ).status
        is AccessStatus.VERIFIED
    )
    isolation = scenario.access(
        binding, kind=AccessKind.ISOLATION, visibility=AccessVisibility.EXCLUDED
    )
    assert (
        scenario.ledger.recipient_access(
            scenario.pin(current),
            binding.extent,
            occurrence=binding.occurrence,
        ).status
        is AccessStatus.UNKNOWN
    )
    scenario.ledger.revoke(
        scenario.credential(AuthorityRole.ATTEST_ACCESS), isolation.issuance.reference
    )
    assert scenario.ledger.recipient_access(
        scenario.pin(current),
        binding.extent,
        occurrence=binding.occurrence,
    ).visible_evidence == (visible.issuance.reference,)


def test_recipient_access_requires_auxiliary_asset_and_cannot_promote_current_assumption(scenario):
    current = scenario.pending()
    binding = make_binding(current)
    scenario.bind(binding, pending=current)
    scenario.access(binding, kind=AccessKind.CURRENT_ASSUMPTION)
    scenario.access(binding, kind=AccessKind.AUXILIARY, occurrence=False)
    assert (
        scenario.ledger.recipient_access(scenario.pin(current), binding.extent).status
        is AccessStatus.UNKNOWN
    )
    assert (
        scenario.ledger.recipient_access(
            scenario.pin(current),
            binding.extent,
            occurrence=binding.occurrence,
        ).status
        is AccessStatus.CONDITIONAL
    )
    authority = scenario.credential(AuthorityRole.BIND_EXTENT)
    auxiliary = AuxiliaryAssetAttestation(
        scope=POLICY_SCOPE, asset=binding.extent.asset, validity=VALIDITY
    )
    with pytest.raises(EvidenceVerificationError, match="auxiliary asset"):
        scenario.ledger.bind_auxiliary(authority, auxiliary, content="different synthetic data")
    record = scenario.ledger.bind_auxiliary(authority, auxiliary, content=current.input.text)
    assert (
        scenario.ledger.recipient_access(scenario.pin(current), binding.extent).status
        is AccessStatus.VERIFIED
    )
    scenario.ledger.revoke(authority, record.issuance.reference)
    assert (
        scenario.ledger.recipient_access(scenario.pin(current), binding.extent).status
        is AccessStatus.UNKNOWN
    )


def test_impact_observations_require_comparable_before_and_after_context(scenario):
    historic = scenario.pending()
    first = make_binding(historic, occurrence=confirmed(scenario.store, historic))
    scenario.bind(first)
    current = scenario.pending()
    second = make_binding(current)
    scenario.bind(second, pending=current)
    output = CombinationOutputReference(
        output_id=uuid4(), content_digest=text_digest("합성 결합"), proof_root=4
    )
    context = ImpactContext(
        business=BUSINESS,
        boundary=BOUNDARY,
        subject_id="synthetic-team",
        assessed_at=scenario.clock.now,
        standard=STANDARD,
    )
    observed = ImpactFact(
        axis=ImpactAxis.IMPORTANCE,
        kind=ImpactFactKind.BUSINESS_EFFECT,
        fact_id="synthetic-effect",
        qualitative_value="fictional-review-attribution",
        basis="synthetic-process-record",
    )
    impact = scenario.credential(AuthorityRole.ATTEST_IMPACT)

    def record(*, individual=None, combined=None, measured=context):
        return scenario.ledger.issue(
            impact,
            ImpactEvidence(
                context=measured,
                individual=individual,
                combined=combined,
                facts=(observed,),
                validity=VALIDITY,
            ),
        ).issuance.reference

    before = (record(individual=first), record(individual=second))
    after = record(combined=output)
    comparison = ImpactComparison(
        context=context,
        individuals=(first, second),
        combined=output,
        before=before,
        after=(after,),
    )
    scenario.clock.now += timedelta(seconds=1)
    snapshot = scenario.pin(current)
    verified = scenario.ledger.impact_basis(snapshot, comparison)
    assert scenario.ledger.is_current(verified, snapshot=snapshot)
    assert [item.individual for item in verified.before] == [first, second]
    assert verified.after[0].combined == output

    for different in (OTHER_UNIT, OTHER_STANDARD_VERSION):
        mixed = record(combined=output, measured=context.model_copy(update={"standard": different}))
        with pytest.raises(EvidenceVerificationError, match="incomparable"):
            scenario.ledger.impact_basis(
                scenario.pin(current),
                comparison.model_copy(update={"after": (mixed,)}),
            )
    no_before = comparison.model_copy(update={"before": before[:1]})
    with pytest.raises(EvidenceVerificationError, match="comparison subjects"):
        scenario.ledger.impact_basis(scenario.pin(current), no_before)
    with pytest.raises(ValidationError, match="Extra inputs"):
        ImpactEvidence.model_validate(
            {
                "context": context,
                "combined": output,
                "facts": (observed,),
                "validity": VALIDITY,
                "increased": True,
            }
        )


def test_a_copied_or_tampered_result_and_payload_have_no_verification_authority(scenario):
    pending = scenario.pending()
    binding = make_binding(pending)
    bound = scenario.bind(binding, pending=pending)
    evidence = scenario.classify(binding)
    policy = scenario.pin(pending).policy
    for record in (bound, evidence, policy):
        tampered = record.issuance.reference.model_copy(update={"digest": "0" * 64})
        assert scenario.ledger.lookup(tampered) is None
        assert scenario.ledger.lookup(record.issuance.reference) == record

    snapshot = scenario.pin(pending)
    check = scenario.ledger.classify(snapshot, binding)
    assert scenario.ledger.is_current(check, snapshot=snapshot)
    assert not scenario.ledger.is_current(check.model_copy(), snapshot=snapshot)
    assert not scenario.ledger.is_current(
        ClassificationCheck.model_validate_json(check.model_dump_json()),
        snapshot=snapshot,
    )
    assert not scenario.ledger.is_current(
        VerificationSnapshot.model_validate_json(snapshot.model_dump_json())
    )
    with pytest.raises(EvidenceVerificationError, match="unauthenticated"):
        scenario.ledger.classify(snapshot.model_copy(), binding)
    object.__setattr__(check, "grade", CONFIDENTIAL)
    assert not scenario.ledger.is_current(check, snapshot=snapshot)
    object.__setattr__(snapshot.policy.value, "observation_seconds", 1)
    assert not scenario.ledger.is_current(snapshot)
    assert (
        scenario.pin(pending).policy.value.observation_seconds
        == synthetic_policy().observation_seconds
    )

    tampered_input = pending.input.model_copy(update={"text": "different synthetic text"})
    tampered_pending = pending.model_copy(update={"input": tampered_input, "analysis": None})
    with pytest.raises(EvidenceVerificationError, match="staged attempt"):
        scenario.pin(tampered_pending)


def test_synthetic_records_cannot_cross_operational_boundary(scenario):
    pending = scenario.pending()
    binding = make_binding(pending)
    scenario.bind(binding, pending=pending)
    evidence = scenario.classify(binding)

    class OperationalPort:
        def __init__(self):
            self.calls = 0

        def lookup_operational(self, _reference):
            self.calls += 1
            return evidence

    port = OperationalPort()
    boundary = OperationalEvidenceBoundary(port)
    reference = evidence.issuance.reference
    assert reference.domain is TrustDomain.SYNTHETIC
    assert boundary.lookup(reference) is None
    assert port.calls == 0
    relabelled_ref = reference.model_copy(update={"domain": TrustDomain.OPERATIONAL})
    assert scenario.ledger.lookup(relabelled_ref) is None
    assert boundary.lookup(relabelled_ref) is None
    assert port.calls == 1
    other = Scenario()
    assert other.ledger.lookup(reference) is None
    with pytest.raises(EvidenceVerificationError, match="credential"):
        other.ledger.issue(
            scenario.credential(AuthorityRole.CLASSIFY), classification(binding, OPEN)
        )


def test_concurrent_history_change_invalidates_verification_before_result(scenario, monkeypatch):
    pending = scenario.pending()
    binding = make_binding(pending)
    scenario.bind(binding, pending=pending)
    scenario.classify(binding)
    snapshot = scenario.pin(pending)
    original = scenario.store.snapshot_is_current
    barrier = Barrier(2, timeout=5)
    checked = False

    def interposed(*args, **kwargs):
        nonlocal checked
        result = original(*args, **kwargs)
        if not checked:
            checked = True
            barrier.wait()
            barrier.wait()
        return result

    def concurrent_change():
        barrier.wait()
        scenario.store.mark_history_lost(SCOPE)
        barrier.wait()

    monkeypatch.setattr(scenario.store, "snapshot_is_current", interposed)
    writer = Thread(target=concurrent_change)
    writer.start()
    try:
        with pytest.raises(EvidenceVerificationError, match="stale"):
            scenario.ledger.classify(snapshot, binding)
    finally:
        writer.join(timeout=5)
    assert not writer.is_alive()
    assert not scenario.ledger.is_current(snapshot)


def test_trusted_business_binding_cannot_be_selected_by_caller_or_rewritten():
    other_business = BUSINESS.model_copy(update={"function_id": "synthetic.secondary"})
    other_grant = AuthorityGrant(
        grant_id=uuid4(),
        issuer_id="synthetic-secondary-route-authority",
        role=AuthorityRole.MAP_ROUTE,
        scope=BOUNDARY.policy_scope(other_business),
        validity=VALIDITY,
    )
    scenario = Scenario(extra_grants=(other_grant,))
    scenario.configure()
    pending = scenario.pending()
    snapshot = scenario.pin(pending)
    competing_boundary = BOUNDARY.model_copy(
        update={"route": BOUNDARY.route.model_copy(update={"version": 2})},
    )
    with pytest.raises(EvidenceVerificationError, match="different business function"):
        scenario.ledger.issue(
            scenario.credentials[other_grant.grant_id],
            RouteMapping(business=other_business, boundary=competing_boundary, validity=VALIDITY),
        )
    with pytest.raises(EvidenceVerificationError, match="trusted route"):
        scenario.ledger.pin(other_business, pending)
    assert scenario.ledger.is_current(snapshot)
    scenario.ledger.issue(
        scenario.credential(AuthorityRole.MAP_ROUTE),
        RouteMapping(business=BUSINESS, boundary=competing_boundary, validity=VALIDITY),
    )
    assert not scenario.ledger.is_current(snapshot)
    assert scenario.pin(pending).binding.boundary == competing_boundary


def test_policy_approval_checks_shared_authority_across_delegations():
    shared = "synthetic-common-principal"
    issue_root = AuthorityGrant(
        grant_id=uuid4(),
        issuer_id=shared,
        role=AuthorityRole.ISSUE_POLICY,
        scope=POLICY_SCOPE,
        validity=VALIDITY,
        may_delegate=True,
    )
    approve_root = issue_root.model_copy(
        update={"grant_id": uuid4(), "role": AuthorityRole.APPROVE_POLICY},
    )
    scenario = Scenario(extra_grants=(issue_root, approve_root))
    issue = scenario.ledger.delegate(
        scenario.credentials[issue_root.grant_id],
        issue_root.model_copy(
            update={
                "grant_id": uuid4(),
                "issuer_id": "synthetic-publication-delegate",
                "parent_id": issue_root.grant_id,
            }
        ),
    )
    approve = scenario.ledger.delegate(
        scenario.credentials[approve_root.grant_id],
        approve_root.model_copy(
            update={
                "grant_id": uuid4(),
                "issuer_id": "synthetic-approval-delegate",
                "parent_id": approve_root.grant_id,
            }
        ),
    )
    published = scenario.ledger.issue(issue, synthetic_policy())
    with pytest.raises(EvidenceVerificationError, match="independent activation"):
        scenario.ledger.approve_policy(approve, published.issuance.reference)
    scenario.ledger.approve_policy(
        scenario.credential(AuthorityRole.APPROVE_POLICY),
        published.issuance.reference,
    )


def test_retention_and_freshness_are_enforced_again_after_snapshot_expires(scenario):
    short = synthetic_policy().model_copy(
        update={
            "policy": VersionReference(identifier="synthetic-v1", version=2),
            "retention_seconds": 20,
        }
    )
    published = scenario.ledger.issue(scenario.credential(AuthorityRole.ISSUE_POLICY), short)
    scenario.ledger.approve_policy(
        scenario.credential(AuthorityRole.APPROVE_POLICY),
        published.issuance.reference,
    )
    historic = scenario.pending()
    binding = make_binding(historic, occurrence=confirmed(scenario.store, historic))
    scenario.bind(binding)
    current = scenario.pending()
    scenario.access(binding, freshness_seconds=10)
    ends = scenario.clock.now + timedelta(seconds=20)

    def capture_access():
        snapshot = scenario.pin(current)
        return snapshot, scenario.ledger.recipient_access(
            snapshot,
            binding.extent,
            occurrence=binding.occurrence,
        )

    first, available = capture_access()
    assert available.status is AccessStatus.VERIFIED
    scenario.clock.now = first.expires_at
    assert not scenario.ledger.is_current(available, snapshot=first)
    _, stale = capture_access()
    assert stale.status is AccessStatus.UNKNOWN

    scenario.access(binding, freshness_seconds=100)
    scenario.clock.now = ends - timedelta(microseconds=1)
    last, available = capture_access()
    assert available.status is AccessStatus.VERIFIED
    assert last.expires_at == ends
    scenario.clock.now = ends
    assert not scenario.ledger.is_current(last)
    _, outside = capture_access()
    assert outside.status is AccessStatus.UNKNOWN


def test_record_status_compares_content_as_well_as_envelope(scenario):
    pending = scenario.pending()
    binding = make_binding(pending)
    scenario.bind(binding, pending=pending)
    evidence = scenario.classify(binding)
    policy = scenario.pin(pending).policy
    for tampered in (
        evidence.model_copy(
            update={
                "value": evidence.value.model_copy(
                    update={
                        "basis": evidence.value.basis.model_copy(
                            update={"decision_id": "different"}
                        )
                    },
                )
            }
        ),
        policy.model_copy(
            update={"value": policy.value.model_copy(update={"retention_seconds": 3})}
        ),
    ):
        assert scenario.ledger.record_status(tampered) is Status.UNVERIFIED
    assert scenario.ledger.record_status(evidence) is Status.VERIFIED
    assert (
        scenario.ledger.record_status(LedgerRecord.model_validate_json(policy.model_dump_json()))
        is Status.VERIFIED
    )
    scenario.ledger.revoke(scenario.credential(AuthorityRole.CLASSIFY), evidence.issuance.reference)
    assert scenario.ledger.record_status(evidence) is Status.REVOKED


def test_same_scope_other_classification_root_cannot_correct_or_revoke():
    different_root = AuthorityGrant(
        grant_id=uuid4(),
        issuer_id="synthetic-separate-classification-authority",
        role=AuthorityRole.CLASSIFY,
        scope=POLICY_SCOPE,
        validity=VALIDITY,
    )
    scenario = Scenario(extra_grants=(different_root,))
    scenario.configure()
    pending = scenario.pending()
    binding = make_binding(pending)
    scenario.bind(binding, pending=pending)
    lineage = uuid4()
    prior = scenario.classify(binding, OPEN, lineage=lineage)
    unrelated = scenario.credentials[different_root.grant_id]
    with pytest.raises(EvidenceVerificationError, match="exact lineage"):
        scenario.ledger.issue(
            unrelated,
            classification(binding, SENSITIVE, lineage=lineage, previous=prior),
        )
    with pytest.raises(EvidenceVerificationError, match="different authority lineage"):
        scenario.ledger.revoke(unrelated, prior.issuance.reference)


def test_future_outbound_occurrence_cannot_be_pinned_or_bound(scenario):
    future = make_pending(scenario.clock.now + timedelta(seconds=10))
    scenario.store.stage(future)
    with pytest.raises(EvidenceVerificationError, match="attempt or history time"):
        scenario.pin(future)
    with pytest.raises(EvidenceVerificationError, match="exact occurrence"):
        scenario.bind(make_binding(future), pending=future)

    history = make_binding(future, occurrence=confirmed(scenario.store, future))
    with pytest.raises(EvidenceVerificationError, match="exact occurrence"):
        scenario.bind(history)
    with pytest.raises(EvidenceVerificationError, match="attempt or history time"):
        scenario.pin(scenario.pending())


@pytest.mark.parametrize("kind", (ExtentKind.WHOLE, ExtentKind.FIELD, ExtentKind.SPAN))
def test_reanalysis_keeps_logical_extent_and_cannot_remap_asset(scenario, kind):
    first = scenario.pending()
    first_binding = make_binding(first, kind=kind, occurrence=confirmed(scenario.store, first))
    reanalyzed = first.analysis.model_copy(
        update={
            "metadata": first.analysis.metadata.model_copy(update={"analysis_id": uuid4()}),
        }
    )
    second = scenario.pending(analysis=reanalyzed)
    second_binding = make_binding(second, kind=kind, occurrence=confirmed(scenario.store, second))
    assert first_binding.occurrence.analysis_id != second_binding.occurrence.analysis_id
    assert first_binding.original_key == second_binding.original_key
    scenario.bind(first_binding)
    alias = second_binding.extent.asset.model_copy(
        update={
            "asset": VersionReference(identifier="synthetic-alias-asset", version=1),
        }
    )
    with pytest.raises(EvidenceVerificationError, match="asset alias"):
        scenario.bind(
            make_binding(second, kind=kind, occurrence=second_binding.occurrence, asset=alias)
        )
    scenario.bind(second_binding)
    scenario.classify(first_binding, CONFIDENTIAL)
    current = scenario.pending()
    check = scenario.ledger.classify(scenario.pin(current), second_binding)
    assert (check.status, check.grade) == (Status.VERIFIED, CONFIDENTIAL)


@pytest.mark.parametrize("kind", (ExtentKind.SPAN, ExtentKind.FIELD))
def test_full_coordinates_are_logically_whole_but_require_exact_classification(scenario, kind):
    current = scenario.pending()
    whole = make_binding(current)
    full_coordinates = ExtentBinding(
        occurrence=whole.occurrence,
        extent=InformationExtent(
            asset=whole.extent.asset,
            kind=kind,
            content_digest=whole.extent.content_digest,
            field_path=("synthetic-full-field",) if kind is ExtentKind.FIELD else (),
            spans=(
                SourceSpan(input_id=current.input.input_id, start=0, end=len(current.input.text)),
            ),
        ),
    )
    assert whole.original_key == full_coordinates.original_key
    for binding in (whole, full_coordinates):
        scenario.bind(binding, pending=current)
    original = scenario.classify(whole, CONFIDENTIAL)
    check = scenario.ledger.classify(scenario.pin(current), full_coordinates)
    assert (check.status, check.grade) == (Status.MISSING, None)
    explicit = scenario.classify(full_coordinates, OPEN)
    snapshot = scenario.pin(current)
    for binding in (whole, full_coordinates):
        check = scenario.ledger.classify(snapshot, binding)
        assert (check.status, check.grade) == (Status.CONFLICT, None)
        assert set(check.evidence) == {original.issuance.reference, explicit.issuance.reference}


def test_access_check_cannot_be_consumed_for_a_different_current_attempt(scenario):
    first = scenario.pending()
    second = scenario.pending()
    bindings = [make_binding(pending) for pending in (first, second)]
    for pending, binding in zip((first, second), bindings, strict=True):
        scenario.bind(binding, pending=pending)
        scenario.access(binding, kind=AccessKind.CURRENT_ASSUMPTION)
    snapshot_a = scenario.pin(first)
    snapshot_b = scenario.pin(second)
    access_a, access_b = (
        scenario.ledger.recipient_access(snapshot, binding.extent, occurrence=binding.occurrence)
        for snapshot, binding in zip((snapshot_a, snapshot_b), bindings, strict=True)
    )
    assert access_a.status is access_b.status is AccessStatus.CONDITIONAL
    assert access_a.boundary == access_b.boundary == BOUNDARY
    assert access_a.business == BUSINESS
    assert access_a.extent == bindings[0].extent
    assert access_a.occurrence == bindings[0].occurrence
    assert scenario.ledger.is_current(access_a, snapshot=snapshot_a)
    assert scenario.ledger.is_current(access_b, snapshot=snapshot_b)
    assert not scenario.ledger.is_current(access_a)
    assert not scenario.ledger.is_current(access_a, snapshot=snapshot_b)
    assert not scenario.ledger.is_current(access_b, snapshot=snapshot_a)
    assert not scenario.ledger.is_current(access_a, snapshot=scenario.pin(first))


def test_mandatory_check_gap_cannot_be_relabelled_to_make_coverage_complete(scenario):
    current = scenario.pending()
    snapshot = scenario.pin(current)
    gap = InspectionGap(
        gap_id=uuid4(),
        check=MandatoryCheck.CLASSIFICATION,
        required=True,
        status=CheckStatus.FAILED,
        reason="synthetic-classification-missing",
    )
    fields = {
        "assessment_id": uuid4(),
        "binding": snapshot.binding,
        "evaluated_at": snapshot.verified_at,
        "expires_at": snapshot.expires_at,
        "policy": snapshot.policy.issuance.reference,
        "coverage": CoverageStatus.COMPLETE,
    }
    assert RiskAssessmentResult(**fields).coverage is CoverageStatus.COMPLETE
    with pytest.raises(ValidationError, match="complete coverage"):
        RiskAssessmentResult(**fields, gaps=(gap,))
    with pytest.raises(ValidationError, match="must be recorded as required"):
        RiskAssessmentResult(**fields, gaps=(gap.model_copy(update={"required": False}),))
    optional = InspectionGap(
        gap_id=uuid4(),
        check=OptionalCheck.SEMANTIC_DISCOVERY,
        required=False,
        status=CheckStatus.FAILED,
        reason="synthetic-optional-search-failed",
    )
    assert RiskAssessmentResult(**fields, gaps=(optional,)).coverage is CoverageStatus.COMPLETE


def test_repeated_asset_under_different_input_ids_cannot_conflict_or_count_twice(scenario):
    historical = scenario.pending()
    original = make_binding(historical, occurrence=confirmed(scenario.store, historical))
    pending = scenario.pending()
    assert historical.input.input_id != pending.input.input_id
    full_span = ExtentBinding(
        occurrence=make_binding(pending).occurrence,
        extent=InformationExtent(
            asset=original.extent.asset,
            kind=ExtentKind.SPAN,
            content_digest=original.extent.content_digest,
            spans=(
                SourceSpan(input_id=pending.input.input_id, start=0, end=len(pending.input.text)),
            ),
        ),
    )
    assert original.original_key == full_span.original_key
    scenario.bind(original)
    scenario.bind(full_span, pending=pending)
    primary = scenario.classify(original, CONFIDENTIAL)
    public = scenario.ledger.classify(scenario.pin(pending), full_span)
    assert (public.status, public.grade) == (Status.MISSING, None)
    contradictory = scenario.classify(full_span, OPEN)
    snapshot = scenario.pin(pending)
    for binding in (original, full_span):
        result = scenario.ledger.classify(snapshot, binding)
        assert (result.status, result.grade) == (Status.CONFLICT, None)
        assert set(result.evidence) == {
            primary.issuance.reference,
            contradictory.issuance.reference,
        }

    with pytest.raises(ValidationError, match="distinct original information"):
        ImpactComparison(
            context=ImpactContext(
                business=BUSINESS,
                boundary=BOUNDARY,
                subject_id="synthetic-team",
                assessed_at=scenario.clock.now,
                standard=STANDARD,
            ),
            individuals=(original, full_span),
            combined=CombinationOutputReference(
                output_id=uuid4(),
                content_digest=text_digest("synthetic output"),
                proof_root=3,
            ),
            before=(primary.issuance.reference,),
            after=(contradictory.issuance.reference,),
        )


def test_same_asset_and_partial_coordinates_accept_distinct_exact_occurrences(scenario):
    historical = scenario.pending()
    original = make_binding(
        historical,
        kind=ExtentKind.FIELD,
        occurrence=confirmed(scenario.store, historical),
    )
    pending = scenario.pending()
    repeated = make_binding(pending, kind=ExtentKind.FIELD, asset=original.extent.asset)
    assert original.original_key == repeated.original_key
    assert original.extent != repeated.extent
    scenario.bind(original)
    scenario.bind(repeated, pending=pending)
    scenario.classify(original, CONFIDENTIAL)
    scenario.classify(repeated, OPEN)
    snapshot = scenario.pin(pending)
    for binding in (original, repeated):
        result = scenario.ledger.classify(snapshot, binding)
        assert (result.status, result.grade) == (Status.CONFLICT, None)
