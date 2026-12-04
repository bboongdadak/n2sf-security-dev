"""Connect the natural-input evaluator to the existing synthetic policy boundary."""

from collections.abc import Callable
from datetime import UTC, datetime
from uuid import uuid4, uuid5
from weakref import WeakKeyDictionary

from security_engine.core.models import PendingExposure, ScopeKey
from security_engine.engines.aggregation import HybridInferenceResult
from security_engine.engines.aggregation.risk.engine import RiskEngine
from security_engine.engines.aggregation.risk.ledger import (
    EvidenceVerificationError,
    ExtentAttestation,
    InMemorySyntheticLedger,
    IssuerCredential,
    RouteMapping,
)
from security_engine.engines.aggregation.risk.models import (
    AssetReference,
    AuthorityGrant,
    AuthorityRole,
    ClassificationBasis,
    ClassificationCheck,
    ClassificationEvidence,
    ExposureOccurrence,
    ExtentBinding,
    ExtentKind,
    InformationExtent,
    InstitutionPolicySnapshot,
    OccurrenceKind,
    RecipientBoundary,
    ValidityWindow,
    VersionReference,
    text_digest,
)
from security_engine.engines.aggregation.risk.synthetic import (
    SYNTHETIC_BUSINESS,
    SYNTHETIC_IMPACT_STANDARD,
    synthetic_policy,
)
from security_engine.engines.classification.synthetic import SyntheticClassificationIssuer
from security_engine.storage import InMemoryEvidenceStore

from .phase69_natural_authority import BoundNaturalAuthority
from .phase69_natural_corpus import CorpusCase
from .phase69_natural_driver import RiskSetup

_CLOCK = datetime(2032, 2, 2, 1, tzinfo=UTC)
_DAY_START = datetime(2032, 2, 2, tzinfo=UTC)
_ROLES = (
    AuthorityRole.MAP_ROUTE,
    AuthorityRole.ISSUE_POLICY,
    AuthorityRole.APPROVE_POLICY,
    AuthorityRole.BIND_EXTENT,
)


def _whole_binding(pending: PendingExposure) -> ExtentBinding:
    digest = text_digest(pending.input.text)
    asset_id = uuid5(pending.input.input_id, pending.scope.model_dump_json())
    return ExtentBinding(
        occurrence=ExposureOccurrence(
            kind=OccurrenceKind.CURRENT,
            scope=pending.scope,
            operation_id=pending.operation_id,
            event_id=pending.event_id,
            input_id=pending.input.input_id,
            analysis_id=(
                pending.analysis.metadata.analysis_id if pending.analysis is not None else None
            ),
        ),
        extent=InformationExtent(
            asset=AssetReference(
                asset=VersionReference(identifier=f"phase69-input-{asset_id}", version=1),
                content_digest=digest,
            ),
            kind=ExtentKind.WHOLE,
            content_digest=digest,
        ),
    )


def _issue_whole_classification(
    ledger: InMemorySyntheticLedger,
    issuer: SyntheticClassificationIssuer,
    store: InMemoryEvidenceStore,
    authority: BoundNaturalAuthority,
    pending: PendingExposure,
    attestation: ExtentAttestation,
) -> None:
    snapshot = ledger.pin(authority.business, pending)
    bound = authority.bind_current(pending, store=store, route=snapshot.binding.boundary.route)
    whole = attestation.binding
    fact = bound.facts.whole_classification
    if (
        fact is None
        or whole.occurrence != bound.occurrence
        or whole.occurrence != snapshot.binding.current
        or whole.extent.kind is not ExtentKind.WHOLE
        or whole.extent.content_digest != bound.facts.source_sha256
        or whole.extent.asset.content_digest != bound.facts.source_sha256
    ):
        raise EvidenceVerificationError("authored whole classification does not match the extent")

    decision = fact.classification
    policy = snapshot.policy.value
    if (
        not isinstance(policy, InstitutionPolicySnapshot)
        or policy.scope != attestation.scope
        or not authority.validity.contains(snapshot.verified_at)
        or authority.classification_policy not in policy.classification_policies
        or not any(
            criterion.criterion_id == decision.institution_criterion
            and criterion.official == decision.official
            for criterion in policy.criteria
        )
        or not ledger.is_current(snapshot)
    ):
        raise EvidenceVerificationError("authored whole classification has no active policy basis")

    evidence = ClassificationEvidence(
        scope=policy.scope,
        extent=whole.extent,
        occurrence=bound.occurrence,
        lineage_id=uuid5(pending.operation_id, decision.decision_id),
        revision=1,
        grade=decision.grade,
        basis=ClassificationBasis(
            official=decision.official,
            institution_criterion=decision.institution_criterion,
            decision_id=decision.decision_id,
        ),
        classification_policy=authority.classification_policy,
        validity=authority.validity,
    )
    issuer.bind_extent(attestation, pending=pending)
    # Extent issuance advances the ledger generation. Pin again before issuing the grade.
    current = ledger.pin(authority.business, pending)
    if (
        current.binding != snapshot.binding
        or current.policy.issuance.reference != snapshot.policy.issuance.reference
        or current.approval != snapshot.approval
        or current.route != snapshot.route
        or not ledger.is_current(current)
    ):
        raise EvidenceVerificationError("whole classification context changed before issuance")
    issuer.issue(evidence)


def build_natural_risk_setup(
    case: CorpusCase,
    *,
    authority: BoundNaturalAuthority | None = None,
    observe_whole_classification: Callable[[ClassificationCheck], None] | None = None,
) -> RiskSetup:
    """Configure one case's replay with synthetic routes, policy and exact extent binding.

    Trusted callers may supply authority already verified against their fixed natural plan.
    If requested, report the ledger's whole-input classification lookup before risk and flow.
    """
    candidate = synthetic_policy()
    validity = ValidityWindow(
        starts_at=_DAY_START,
        ends_at=_DAY_START + (candidate.validity.ends_at - candidate.validity.starts_at),
    )
    routes = {}
    for recipient in dict.fromkeys(turn.recipient_scope_id for turn in case.turns):
        scope = ScopeKey(**case.scope.model_dump(), recipient_scope_id=recipient)
        routes[scope] = RouteMapping(
            business=SYNTHETIC_BUSINESS,
            boundary=RecipientBoundary(
                scope=scope,
                # build_natural_turns maps the declared recipient to InputContext.destination_id.
                route=VersionReference(identifier=recipient, version=1),
            ),
            validity=validity,
        )
    if authority is not None:
        route = routes.get(authority.scope)
        if (
            route is None
            or route.boundary.route != authority.route
            or route.business != authority.business
        ):
            raise EvidenceVerificationError("authority does not use a configured replay route")

    ledger_contexts: WeakKeyDictionary[
        InMemorySyntheticLedger,
        tuple[InMemoryEvidenceStore, dict[tuple[ScopeKey, AuthorityRole], IssuerCredential]],
    ] = WeakKeyDictionary()

    def ledger_factory(store: InMemoryEvidenceStore) -> InMemorySyntheticLedger:
        grants = {
            (scope, role): AuthorityGrant(
                grant_id=uuid4(),
                issuer_id=f"phase69-{role.value}",
                role=role,
                scope=route.scope,
                validity=validity,
            )
            for scope, route in routes.items()
            for role in _ROLES
        }
        if authority is not None:
            grants[authority.scope, AuthorityRole.CLASSIFY] = AuthorityGrant(
                grant_id=uuid4(),
                issuer_id="phase69-classify",
                role=AuthorityRole.CLASSIFY,
                scope=routes[authority.scope].scope,
                validity=authority.validity,
            )
        ledger, credentials = InMemorySyntheticLedger.bootstrap(
            store,
            grants.values(),
            clock=lambda: _CLOCK,
            impact_standards=(SYNTHETIC_IMPACT_STANDARD,),
        )
        for scope, route in routes.items():
            ledger.issue(credentials[grants[scope, AuthorityRole.MAP_ROUTE].grant_id], route)
            policy = candidate.model_copy(
                update={
                    "scope": route.scope,
                    # The ledger keys publication IDs by institution, independently of scope.
                    "policy": VersionReference(
                        identifier=f"{candidate.policy.identifier}-phase69-{scope.recipient_scope_id}",
                        version=candidate.policy.version,
                    ),
                    "validity": validity,
                }
            )
            publication = ledger.issue(
                credentials[grants[scope, AuthorityRole.ISSUE_POLICY].grant_id], policy
            )
            ledger.approve_policy(
                credentials[grants[scope, AuthorityRole.APPROVE_POLICY].grant_id],
                publication.issuance.reference,
            )
        ledger_contexts[ledger] = (
            store,
            {
                key: credentials[grant.grant_id]
                for key, grant in grants.items()
                if grant.role in (AuthorityRole.BIND_EXTENT, AuthorityRole.CLASSIFY)
            },
        )
        return ledger

    def prepare_evidence(
        ledger: InMemorySyntheticLedger,
        _risk: RiskEngine,
        _hybrid: HybridInferenceResult,
        pending: PendingExposure,
    ) -> ExtentBinding:
        route = routes.get(pending.scope)
        context = ledger_contexts.get(ledger)
        if (
            context is None
            or route is None
            or route.boundary.route.identifier != pending.input.context.destination_id
        ):
            raise EvidenceVerificationError(
                "pending attempt does not use a configured replay route"
            )
        store, credentials = context
        whole = _whole_binding(pending)
        attestation = ExtentAttestation(scope=route.scope, binding=whole, validity=validity)
        binder = credentials[pending.scope, AuthorityRole.BIND_EXTENT]
        if authority is not None and authority.has_current_whole_classification(
            pending.operation_id
        ):
            issuer = SyntheticClassificationIssuer(
                ledger,
                binding_credential=binder,
                classification_credential=credentials[authority.scope, AuthorityRole.CLASSIFY],
            )
            _issue_whole_classification(ledger, issuer, store, authority, pending, attestation)
        else:
            ledger.bind_extent(binder, attestation, pending=pending)
        if observe_whole_classification is not None:
            snapshot = ledger.pin(SYNTHETIC_BUSINESS, pending)
            observe_whole_classification(ledger.classify(snapshot, whole))
        return whole

    return RiskSetup(ledger_factory, SYNTHETIC_BUSINESS, prepare_evidence)
