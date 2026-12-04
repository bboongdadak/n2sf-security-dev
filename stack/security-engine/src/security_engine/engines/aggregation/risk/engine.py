"""Evaluate information aggregation risk using authenticated, bounded evidence."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from queue import Empty, SimpleQueue
from threading import RLock
from time import monotonic
from uuid import UUID, uuid4
from weakref import ReferenceType, ref

from pydantic import ValidationError

from security_engine.core.models import CoverageStatus, IdentityAuthoritySnapshot, PendingExposure

from .._graph_models import GraphClaim
from .._graph_projection import Projection
from .._inference_models import ClaimValidity, InferenceIssue, InferenceNovelty, RuleRegistry
from .._semantic_models import HybridInferenceResult, SemanticIssue
from ..hybrid_inference import HybridInferenceEngine
from .assessment_evidence import EvidenceIndex, ProofAccess, claim_occurrence
from .impact import compare_impact
from .ledger import (
    EvidenceBudgetError,
    EvidenceVerificationError,
    InMemorySyntheticLedger,
    PolicyUnavailableError,
    VerificationSnapshot,
    _deadline,
)
from .models import (
    AccessStatus,
    BusinessFunction,
    CheckStatus,
    ClassificationCheck,
    ClauseAssessment,
    ClauseCondition,
    CombinationOutputReference,
    ExposureOccurrence,
    ExtentBinding,
    ImpactChange,
    InferenceVerification,
    InspectionGap,
    InstitutionPolicySnapshot,
    MandatoryCheck,
    OfficialBasisReference,
    OfficialProvision,
    OptionalCheck,
    PolicyLimits,
    PolicyRule,
    ProofAssessmentEvidence,
    ProofRuleReference,
    RecommendationStatus,
    RecommendationTarget,
    RiskAssessmentResult,
    RiskCosts,
    RiskFinding,
    RiskStatus,
    SecurityGrade,
    TargetRecommendation,
    ValidityWindow,
)
from .proofs import HeadKey, ProofWitness, View, iter_proofs

type AuthorityContext = tuple[IdentityAuthoritySnapshot | None, tuple[ClaimValidity, ...]]
type ContextProvider = Callable[[PendingExposure], AuthorityContext]

_GRADE = {SecurityGrade.OPEN: 0, SecurityGrade.SENSITIVE: 1, SecurityGrade.CONFIDENTIAL: 2}
_LINK = OfficialProvision.HIGHER_GRADE_LINK
_IMPACT = OfficialProvision.SAME_GRADE_IMPACT
_LIMITS = PolicyLimits(
    max_proof_alternatives=2000,
    max_work_items=100_000,
    result_lifetime_seconds=300,
    max_lookup_operations=10_000,
    max_duration_ms=5000,
)


class AssessmentLimitError(EvidenceBudgetError):
    """One of the assessment's configured resource ceilings was reached."""


@dataclass(frozen=True, slots=True, repr=False)
class ProofDescriptor:
    view: View
    proof: ProofRuleReference
    output: CombinationOutputReference
    participants: tuple[ExtentBinding, ...]


@dataclass(slots=True)
class _Budget:
    started: float = field(default_factory=monotonic)
    limits: PolicyLimits = _LIMITS
    used: int = 0
    lookups: int = 0
    proofs: int = 0

    def configure(self, policy: PolicyLimits) -> None:
        self.limits = PolicyLimits(
            max_proof_alternatives=min(
                policy.max_proof_alternatives, _LIMITS.max_proof_alternatives
            ),
            max_work_items=min(policy.max_work_items, _LIMITS.max_work_items),
            max_lookup_operations=min(policy.max_lookup_operations, _LIMITS.max_lookup_operations),
            max_duration_ms=min(policy.max_duration_ms, _LIMITS.max_duration_ms),
            result_lifetime_seconds=policy.result_lifetime_seconds,
        )
        self.take(0)

    def take(self, count: int = 1) -> None:
        self.check_time()
        if self.used + count > self.limits.max_work_items:
            raise AssessmentLimitError("work-limit")
        self.used += count

    def check_time(self) -> None:
        if (monotonic() - self.started) * 1000 >= self.limits.max_duration_ms:
            raise AssessmentLimitError("deadline")

    def lookup(self) -> None:
        self.take()
        if self.lookups + 1 >= self.limits.max_lookup_operations:
            raise AssessmentLimitError("lookup-limit")
        self.lookups += 1

    def proof(self) -> None:
        self.take()
        if self.proofs >= self.limits.max_proof_alternatives:
            raise AssessmentLimitError("proof-limit")
        self.proofs += 1

    def finish_lookup(self) -> None:
        self.check_time()
        if self.lookups >= self.limits.max_lookup_operations:
            raise AssessmentLimitError("lookup-limit")
        self.lookups += 1

    def costs(self) -> RiskCosts:
        return RiskCosts(
            visited_proofs=self.proofs,
            work_items=self.used,
            lookup_operations=self.lookups,
            elapsed_seconds=monotonic() - self.started,
        )


@dataclass(slots=True)
class _Run:
    snapshot: VerificationSnapshot
    budget: _Budget
    expires_at: datetime
    gaps: dict[tuple[object, ...], InspectionGap] = field(default_factory=dict)
    classifications: dict[ExtentBinding, ClassificationCheck] = field(default_factory=dict)
    findings: list[tuple[RiskFinding, ProofWitness, PolicyRule]] = field(default_factory=list)
    rejected: list[ProofAssessmentEvidence] = field(default_factory=list)
    visible: dict[tuple[str, HeadKey], list[tuple[ProofWitness, ProofAccess]]] = field(
        default_factory=lambda: defaultdict(list)
    )
    exact_visibility: dict[tuple[str, int], ProofAccess] = field(default_factory=dict)
    rule_heads: dict[ProofRuleReference, str] = field(default_factory=dict)

    @property
    def policy(self) -> InstitutionPolicySnapshot:
        value = self.snapshot.policy.value
        assert isinstance(value, InstitutionPolicySnapshot)
        return value

    def gap(
        self,
        check: MandatoryCheck | OptionalCheck,
        reason: str,
        *,
        required: bool = True,
        status: CheckStatus = CheckStatus.PARTIAL,
        target: RecommendationTarget | None = None,
        provision: OfficialProvision | None = None,
    ) -> None:
        key = (check, reason, required, target, provision)
        if key not in self.gaps:
            self.gaps[key] = InspectionGap(
                gap_id=uuid4(),
                check=check,
                policy=self.snapshot.policy.issuance.reference,
                status=status,
                required=required,
                reason=reason,
                extent=target.linked_extent.extent if target and target.linked_extent else None,
                target=target,
                reason_provision=provision,
            )


@dataclass(frozen=True, slots=True)
class _Issued:
    assessment: ReferenceType[RiskAssessmentResult]
    source: HybridInferenceResult
    snapshot: VerificationSnapshot


@dataclass(slots=True)
class _Publication:
    latest: ReferenceType[RiskAssessmentResult] | None = None
    revision: object | None = None
    in_flight: int = 0


def _since(value: datetime, seconds: int) -> datetime:
    try:
        return value - timedelta(seconds=seconds)
    except OverflowError:
        return datetime.min.replace(tzinfo=UTC)


def _provision_reason(provision: OfficialProvision) -> OfficialBasisReference:
    return OfficialBasisReference(provision=provision)


def _independent_scopes(items: tuple[ExtentBinding, ...]) -> bool:
    if len({item.substantive_key for item in items}) != len(items):
        return False
    for index, left in enumerate(items):
        for right in items[index + 1 :]:
            if left.extent.asset.content_digest != right.extent.asset.content_digest:
                continue
            if any(
                a.start < b.end and b.start < a.end
                for a in left.extent.spans
                for b in right.extent.spans
            ):
                return False
    return True


class RiskEngine:
    """Consume original hybrid results and a current trusted authority context."""

    def __init__(
        self,
        hybrid: HybridInferenceEngine,
        ledger: InMemorySyntheticLedger,
        *,
        context_provider: ContextProvider,
    ) -> None:
        self._hybrid = hybrid
        self._ledger = ledger
        self._context_provider = context_provider
        self._issued: dict[int, _Issued] = {}
        self._publications: dict[ExposureOccurrence, _Publication] = {}
        self._released: SimpleQueue[tuple[int, ReferenceType[RiskAssessmentResult]]] = SimpleQueue()
        self._lock = RLock()

    def assess(
        self, result: HybridInferenceResult, *, business: BusinessFunction, current: PendingExposure
    ) -> RiskAssessmentResult:
        """Return an assessment for the active policy and exact staged attempt."""
        budget = _Budget()
        try:
            run = self._pin(business, current, budget)
        except PolicyUnavailableError as exc:
            return self._without_policy(exc, budget)
        except AssessmentLimitError as exc:
            snapshot = exc.diagnostic_snapshot
            if snapshot is None:
                raise
            run = _Run(snapshot, budget, snapshot.expires_at)
            run.gap(MandatoryCheck.POLICY, str(exc), status=CheckStatus.FAILED)
            return self._result(run)
        try:
            context, authority, validity = self._origin(result, current, run)
        except AssessmentLimitError as exc:
            run.gap(MandatoryCheck.POLICY, str(exc), status=CheckStatus.FAILED)
            return self._result(run)
        except (EvidenceVerificationError, ValidationError):
            run.gap(
                MandatoryCheck.ISSUANCE, "original-inference-unavailable", status=CheckStatus.FAILED
            )
            return self._result(run)
        self._upstream_checks(run, result)
        try:
            index = self._index(run)
            self._evaluate(run, index, self._proofs(run, context, result, authority, validity))
        except AssessmentLimitError as exc:
            run.gap(MandatoryCheck.COUNTEREVIDENCE, str(exc))
        except EvidenceVerificationError:
            return self._stale(run)
        assessment = self._result(run, bool(result.hypotheses))
        occurrence = run.snapshot.binding.current
        with self._registration(occurrence) as publication:
            while True:
                with self._lock:
                    previous_revision = publication.revision
                try:
                    run.budget.finish_lookup()
                    if not self._origin_current(result, current, run):
                        return self._stale(run)
                    run.budget.check_time()
                    assessed = assessment.model_copy(update={"costs": run.budget.costs()})
                    # Revalidate authority if another assessment registered during this check.
                    if self._issue(assessed, result, run, previous_revision):
                        return assessed
                except AssessmentLimitError as exc:
                    run.gap(MandatoryCheck.TIME, str(exc), status=CheckStatus.FAILED)
                    return self._result(run, bool(result.hypotheses))
                except (EvidenceVerificationError, ValidationError):
                    return self._stale(run)

    def identify_proofs(
        self, result: HybridInferenceResult, *, business: BusinessFunction, current: PendingExposure
    ) -> tuple[ProofDescriptor, ...]:
        """Return attestation subjects for a trusted evidence issuer."""
        run = self._pin(business, current, _Budget())
        context, authority, validity = self._origin(result, current, run)
        index = self._index(run)
        descriptors = []
        for witness in self._proofs(run, context, result, authority, validity):
            if witness.proof is None or witness.inference is not InferenceVerification.CONFIRMED:
                continue
            participants = index.participants(witness)
            if participants and len(participants) >= 2:
                descriptors.append(
                    ProofDescriptor(
                        witness.view,
                        witness.proof,
                        witness.output,
                        participants,
                    )
                )
        run.budget.finish_lookup()
        if not self._origin_current(result, current, run) or not self._ledger.is_current(
            run.snapshot
        ):
            raise EvidenceVerificationError("proof subject changed during lookup")
        run.budget.check_time()
        return tuple(dict.fromkeys(descriptors))

    def is_current(self, assessment: RiskAssessmentResult, *, current: PendingExposure) -> bool:
        """Check issuance and all authoritative versions at the consumption boundary."""
        with self._lock:
            self._reap_released()
            issued = self._issued.get(id(assessment))
            if issued is None or issued.assessment() is not assessment:
                return False
        try:
            authority, validity = self._current_context(current)
            context = self._hybrid._verified_risk_context(
                issued.source, authority=authority, current=current, validity=validity
            )
            return (
                context is not None
                and self._ledger.verifies_registry(context[1])
                and self._ledger._assessment_is_current(issued.snapshot, assessment, current)
            )
        except (EvidenceVerificationError, ValidationError):
            return False

    def is_latest(self, assessment: RiskAssessmentResult, *, current: PendingExposure) -> bool:
        """Require the most recently issued current assessment for the exact attempt."""
        if not self.is_current(assessment, current=current):
            return False
        with self._lock:
            issued = self._issued[id(assessment)]
            publication = self._publications.get(issued.snapshot.binding.current)
            return publication is not None and publication.latest is issued.assessment

    def _pin(self, business: BusinessFunction, current: PendingExposure, budget: _Budget) -> _Run:
        budget.lookup()
        snapshot = self._ledger.pin(
            business, current, charge=budget.take, configure_limits=budget.configure
        )
        return _Run(snapshot, budget, snapshot.expires_at)

    def _current_context(self, pending: PendingExposure) -> AuthorityContext:
        try:
            authority, validity = self._context_provider(pending)
            if authority is not None and type(authority) is not IdentityAuthoritySnapshot:
                raise TypeError("identity authority has an invalid type")
            if type(validity) is not tuple:
                raise TypeError("validity observations require a tuple")
            return authority, validity
        except Exception as exc:
            raise EvidenceVerificationError(
                "current identity or validity source is unavailable"
            ) from exc

    @staticmethod
    def _without_policy(failure: PolicyUnavailableError, budget: _Budget) -> RiskAssessmentResult:
        now = failure.observed_at
        return RiskAssessmentResult(
            assessment_id=uuid4(),
            binding=failure.binding,
            policy=None,
            evaluated_at=now,
            expires_at=_deadline(now, _LIMITS.result_lifetime_seconds),
            coverage=CoverageStatus.FAILED,
            gaps=(
                InspectionGap(
                    gap_id=uuid4(),
                    check=MandatoryCheck.POLICY,
                    required=True,
                    status=CheckStatus.FAILED,
                    reason="approved-policy-unavailable",
                ),
            ),
            costs=budget.costs(),
            clauses=tuple(
                ClauseAssessment(
                    reason=_provision_reason(reason),
                    condition=ClauseCondition.UNDETERMINED,
                    recommendation=RecommendationStatus.REVIEW_REQUIRED,
                )
                for reason in (_LINK, _IMPACT)
            ),
        )

    def _index(self, run: _Run) -> EvidenceIndex:
        run.budget.lookup()
        records = self._ledger.assessment_evidence(run.snapshot, run.budget.take)
        return EvidenceIndex(records, run.policy, run.budget.take)

    def _origin(
        self, result: HybridInferenceResult, current: PendingExposure, run: _Run
    ) -> tuple[
        tuple[Projection, RuleRegistry], IdentityAuthoritySnapshot | None, tuple[ClaimValidity, ...]
    ]:
        run.budget.lookup()
        authority, validity = self._current_context(current)
        run.budget.take(len(validity) + (len(authority.assertions) if authority else 0))
        context = self._hybrid._verified_risk_context(
            result, authority=authority, current=current, validity=validity
        )
        if (
            context is None
            or result.rules.snapshot.token != run.snapshot.binding.history
            or not self._ledger.verifies_registry(context[1])
        ):
            raise EvidenceVerificationError("original inference and verification snapshot differ")
        run.budget.take(len(context[1].rules))
        run.rule_heads = {
            ProofRuleReference(
                registry_version=context[1].version, rule_id=rule.rule_id, rule_version=rule.version
            ): rule.head_predicate
            for rule in context[1].rules
        }
        now = run.snapshot.verified_at
        for item in validity:
            run.budget.take()
            for instant in (item.valid_from, item.valid_until):
                if now < instant < run.expires_at:
                    run.expires_at = instant
        return context, authority, validity

    def _origin_current(
        self, result: HybridInferenceResult, current: PendingExposure, run: _Run
    ) -> bool:
        authority, validity = self._current_context(current)
        context = self._hybrid._verified_risk_context(
            result, authority=authority, current=current, validity=validity
        )
        return (
            result.rules.snapshot.token == run.snapshot.binding.history
            and context is not None
            and self._ledger.verifies_registry(context[1])
        )

    @staticmethod
    def _proofs(run: _Run, context, result, authority, validity) -> Iterable[ProofWitness]:
        now = run.snapshot.verified_at
        for witness in iter_proofs(
            context,
            result,
            authority=authority,
            validity=validity,
            assessed_at=now,
            observed_since=_since(now, run.policy.observation_seconds),
            charge=run.budget.take,
            issue=run.gap,
        ):
            run.budget.proof()
            yield witness

    @staticmethod
    def _upstream_checks(run: _Run, result: HybridInferenceResult) -> None:
        rules = result.rules
        if rules.coverage_issues or rules.graph_issues:
            run.gap(MandatoryCheck.HISTORY, "inference-history-or-graph-incomplete")
        if rules.identity_issues:
            run.gap(MandatoryCheck.IDENTITY, "inference-identity-incomplete")
        for issue in rules.issues:
            if issue in (InferenceIssue.VALIDITY_UNKNOWN, InferenceIssue.VALIDITY_UNAVAILABLE):
                check = MandatoryCheck.TIME
            elif issue in (
                InferenceIssue.IDENTITY_UNRESOLVED,
                InferenceIssue.IDENTITY_LIMIT,
                InferenceIssue.IDENTITY_INCONSISTENT,
                InferenceIssue.DISTINCTNESS_UNVERIFIED,
            ):
                check = MandatoryCheck.IDENTITY
            else:
                check = MandatoryCheck.COUNTEREVIDENCE
            # A refuted or disjoint alternative is covered by its own witness, not a gap alone.
            if issue not in (InferenceIssue.CONFLICTING_CLAIMS, InferenceIssue.VALIDITY_CONFLICT):
                run.gap(check, issue.value)
        if rules.coverage is CoverageStatus.FAILED:
            run.gap(
                MandatoryCheck.COUNTEREVIDENCE, "rule-inference-failed", status=CheckStatus.FAILED
            )
        if result.graph_search_issues or SemanticIssue.GRAPH_SEARCH_LIMIT in result.issues:
            run.gap(MandatoryCheck.HISTORY, "semantic-graph-search-incomplete")
        declared = set(run.policy.optional_checks) | set(run.policy.required_additional_checks)
        for issue in result.issues:
            check = (
                OptionalCheck.METRICS
                if issue is SemanticIssue.USAGE_UNAVAILABLE
                else OptionalCheck.SEMANTIC_DISCOVERY
            )
            if check in declared and issue is not SemanticIssue.GRAPH_SEARCH_LIMIT:
                run.gap(check, issue.value, required=check in run.policy.required_additional_checks)
        if (
            OptionalCheck.METRICS in declared
            and result.metrics.calls > 0
            and (result.metrics.input_tokens is None or result.metrics.output_tokens is None)
        ):
            run.gap(
                OptionalCheck.METRICS,
                "semantic-usage-unavailable",
                required=OptionalCheck.METRICS in run.policy.required_additional_checks,
            )
        if OptionalCheck.SEMANTIC_DISCOVERY in declared and result.counterevidence:
            run.gap(
                OptionalCheck.SEMANTIC_DISCOVERY,
                "semantic-counterevidence-unverified",
                required=OptionalCheck.SEMANTIC_DISCOVERY in run.policy.required_additional_checks,
            )

    def _evaluate(self, run: _Run, index: EvidenceIndex, proofs: Iterable[ProofWitness]) -> None:
        rules = defaultdict(list)
        by_predicate = defaultdict(list)
        rule_count = len(run.policy.rules)
        run.budget.take(rule_count * max(1, rule_count.bit_length()))
        for rule in sorted(run.policy.rules, key=lambda item: -item.priority):
            rules[rule.proof].append(rule)
            by_predicate[run.rule_heads[rule.proof]].append(rule)
        for witness in proofs:
            applicable = rules.get(witness.proof, ())
            if witness.comparison_only:
                applicable = by_predicate.get(witness.predicate, ())
            if not applicable:
                continue
            run.budget.lookup()
            participants = index.participants(witness)
            if witness.inference is InferenceVerification.REJECTED and witness.proof is not None:
                run.rejected.append(
                    ProofAssessmentEvidence(
                        output=witness.output,
                        proof=witness.proof,
                        participants=participants or (),
                        sources=self._source_references(witness.claims),
                        counterevidence=self._source_references(witness.refutations),
                    )
                )
                continue
            if not participants:
                run.gap(MandatoryCheck.SCOPE, "proof-participant-extent-unavailable")
                continue
            for rule in applicable:
                run.budget.lookup()
                access = index.access(witness, participants, rule, run.snapshot.verified_at)
                identifier = rule.rule.identifier
                run.exact_visibility[identifier, id(witness)] = access
                for key in (witness.family, *witness.comparison_families):
                    run.budget.take()
                    run.visible[identifier, key].append((witness, access))
                if witness.comparison_only or len(participants) < 2:
                    continue
                classifications = self._classifications(run, index, participants)
                for finding in self._findings(
                    run, index, witness, rule, participants, classifications, access
                ):
                    run.findings.append((finding, witness, rule))

    @staticmethod
    def _classifications(
        run: _Run, index: EvidenceIndex, participants: tuple[ExtentBinding, ...]
    ) -> tuple[ClassificationCheck, ...]:
        for binding in participants:
            if binding not in run.classifications:
                run.budget.lookup()
                run.classifications[binding] = index.classification(binding)
        return tuple(run.classifications[item] for item in participants)

    def _findings(
        self, run, index, witness, rule, participants, classifications, access
    ) -> Iterable[RiskFinding]:
        verified = witness.inference is InferenceVerification.CONFIRMED
        if rule.reason.provision is _LINK:
            for item in classifications:
                run.budget.take(len(classifications))
                if item.grade not in (None, rule.anchor_grade):
                    continue
                linked = tuple(
                    other
                    for other in classifications
                    if (
                        other.binding != item.binding
                        and _independent_scopes((item.binding, other.binding))
                        and other.grade is not None
                        and _GRADE[other.grade] > _GRADE[rule.anchor_grade]
                    )
                )
                known_anchor = verified and item.grade is not None
                known = known_anchor and all(check.grade is not None for check in classifications)
                condition = (
                    ClauseCondition.MET
                    if known_anchor and linked
                    else ClauseCondition.NOT_MET
                    if known
                    else ClauseCondition.UNDETERMINED
                )
                target = RecommendationTarget(linked_extent=item.binding)
                for higher in linked or (None,):
                    yield self._finding(
                        run,
                        index,
                        witness,
                        rule,
                        participants,
                        classifications,
                        access,
                        target=target,
                        condition=condition,
                        original_grade=item.grade,
                        higher=higher.binding if higher is not None else None,
                    )
            return

        target = RecommendationTarget(combined=witness.output)
        all_known = verified and all(item.grade is not None for item in classifications)
        same_grade = all(item.grade is rule.anchor_grade for item in classifications)
        axes = impact_refs = ()
        if not all_known:
            condition = ClauseCondition.UNDETERMINED
        else:
            run.budget.take(sum(len(item.extent.spans) + 1 for item in participants) ** 2)
            condition = ClauseCondition.NOT_MET
            if same_grade and _independent_scopes(participants):
                standard = rule.comparison
                assert standard is not None
                run.budget.lookup()
                valid_since = max(
                    run.policy.validity.starts_at, *(c.source.observed_at for c in witness.claims)
                )
                if witness.interval is not None:
                    valid_since = max(valid_since, witness.interval[0])
                axes, impact_refs = compare_impact(
                    standard,
                    rule.protected_subject,
                    participants,
                    witness.output,
                    index.impact(rule),
                    run.budget.take,
                    valid_since=valid_since,
                )
                changes = {axis.change for axis in axes}
                if ImpactChange.UNDETERMINED in changes:
                    run.gap(
                        MandatoryCheck.IMPACT,
                        "impact-observations-incomplete-or-conflicting",
                        target=target,
                        provision=rule.reason.provision,
                    )
                    condition = ClauseCondition.UNDETERMINED
                if ImpactChange.INCREASED in changes:
                    condition = ClauseCondition.MET
        yield self._finding(
            run,
            index,
            witness,
            rule,
            participants,
            classifications,
            access,
            target=target,
            condition=condition,
            original_grade=rule.anchor_grade if all_known and same_grade else None,
            axes=axes,
            impact_refs=impact_refs,
        )

    @staticmethod
    def _finding(
        run,
        index,
        witness,
        rule,
        participants,
        classifications,
        access,
        *,
        target,
        condition,
        original_grade,
        higher=None,
        axes=(),
        impact_refs=(),
    ) -> RiskFinding:
        def gap(check: MandatoryCheck, reason: str) -> None:
            run.gap(check, reason, target=target, provision=rule.reason.provision)

        if access.status in (AccessStatus.UNKNOWN, AccessStatus.CONDITIONAL):
            gap(MandatoryCheck.VISIBILITY, "recipient-join-or-availability-unverified")
        for item in classifications:
            if item.grade is None:
                gap(MandatoryCheck.CLASSIFICATION, f"proof-classification-{item.status.value}")
        classification_refs = tuple(
            dict.fromkeys(ref for check in classifications for ref in check.evidence)
        )
        recommend = RecommendationStatus.REVIEW_REQUIRED
        risk = RiskStatus.POTENTIAL
        recommended_grade = existing_grade = None
        target_refs = ()
        if access.status is AccessStatus.EXCLUDED or condition is ClauseCondition.NOT_MET:
            recommend = RecommendationStatus.NO_UPLIFT
            risk = RiskStatus.NONE_IN_SCOPE
        elif access.status is AccessStatus.VERIFIED and condition is ClauseCondition.MET:
            risk = RiskStatus.CONFIRMED
            run.budget.lookup()
            qualification, existing, grades = index.target(rule, target, witness.output)
            target_refs = (*qualification, *existing)
            if len(grades) > 1:
                gap(MandatoryCheck.CLASSIFICATION, "existing-output-classification-conflict")
            else:
                existing_grade = next(iter(grades), None)
                goal = rule.target_grade
                if (
                    goal is not None
                    and existing_grade is not None
                    and _GRADE[existing_grade] >= _GRADE[goal]
                ):
                    recommend = RecommendationStatus.NO_UPLIFT
                elif goal is not None and qualification:
                    recommend = RecommendationStatus.RECOMMEND
                    recommended_grade = goal
                else:
                    gap(MandatoryCheck.POLICY, "target-criterion-evidence-unavailable")
        elif witness.inference is InferenceVerification.POTENTIAL:
            gap(MandatoryCheck.IDENTITY, "proof-not-independently-confirmed")
        extents = index.attestation_refs(participants)
        dependencies = tuple(
            dict.fromkeys(
                (*extents, *classification_refs, *access.references, *impact_refs, *target_refs)
            )
        )
        valid_from = max(
            run.policy.validity.starts_at, *(c.source.observed_at for c in witness.claims)
        )
        valid_until = run.policy.validity.ends_at
        for annotation in witness.validity:
            valid_from = max(valid_from, annotation.valid_from)
            valid_until = min(valid_until, annotation.valid_until)
        for claim in witness.claims:
            if claim_occurrence(claim).kind.value == "confirmed":
                valid_until = min(
                    valid_until,
                    _deadline(claim.source.observed_at, run.policy.observation_seconds),
                    _deadline(claim.source.observed_at, run.policy.retention_seconds),
                )
        for reference in dependencies:
            window = index.validity(reference)
            valid_from = max(valid_from, window.starts_at)
            valid_until = min(valid_until, window.ends_at)
        window = (
            ValidityWindow(starts_at=valid_from, ends_at=valid_until)
            if valid_from < valid_until
            else None
        )
        basis = ProofAssessmentEvidence(
            output=witness.output,
            proof=rule.proof,
            participants=participants,
            extent_attestations=extents,
            classifications=classification_refs,
            access=access.references,
            impact=impact_refs,
            target_criterion=target_refs,
            validity=window,
            identity_assertions=access.assertions,
            counterevidence=RiskEngine._source_references(witness.refutations),
            sources=RiskEngine._source_references(witness.claims),
        )
        return RiskFinding(
            reason=rule.reason,
            condition=condition,
            target=target,
            higher_grade_extent=higher,
            alternatives=(dependencies,),
            recommendation=recommend,
            recommended_grade=recommended_grade,
            risk=risk,
            inference=witness.inference,
            inference_novelty=witness.original_novelty,
            recipient_novelty=InferenceNovelty.UNDETERMINED,
            access=access.status,
            exposure=access.exposure,
            policy_rule=rule.rule,
            original_grade=original_grade,
            existing_output_grade=existing_grade,
            impact_axes=axes,
            proof_evidence=basis,
        )

    @staticmethod
    def _source_references(
        claims: tuple[GraphClaim, ...],
    ) -> tuple[tuple[ExposureOccurrence, UUID], ...]:
        return tuple((claim_occurrence(claim), claim.statement.statement_id) for claim in claims)

    @staticmethod
    def _visible_alignment(
        left: ProofWitness,
        left_access: ProofAccess,
        right: ProofWitness,
        right_access: ProofAccess,
    ) -> bool:
        if len(left.arguments) != len(right.arguments):
            return False
        for lhs, rhs in zip(left.arguments, right.arguments, strict=True):
            if lhs.alias != rhs.alias or lhs.literal != rhs.literal:
                return False
            if lhs.entity is None or rhs.entity is None:
                if lhs.entity is not rhs.entity:
                    return False
                continue
            if lhs.entity.local_key == rhs.entity.local_key:
                continue
            if not left_access.visible_keys.get(lhs.entity, frozenset()).intersection(
                right_access.visible_keys.get(rhs.entity, frozenset())
            ):
                return False
        return True

    @classmethod
    def _novelty(cls, run: _Run, witness: ProofWitness, rule: PolicyRule) -> InferenceNovelty:
        matches = defaultdict(set)
        identifier = rule.rule.identifier
        current_access = run.exact_visibility[identifier, id(witness)]
        seen = set()
        for key in (witness.family, *witness.comparison_families):
            for other, access in run.visible[identifier, key]:
                run.budget.take(1 + len(witness.arguments))
                if id(other) in seen:
                    continue
                seen.add(id(other))
                if access.status is AccessStatus.EXCLUDED:
                    matches[other.view].add(access.status)
                elif other.inference is not InferenceVerification.CONFIRMED:
                    matches[other.view].add(AccessStatus.UNKNOWN)
                elif other.family == witness.family:
                    matches[other.view].add(access.status)
                elif (
                    current_access.status is AccessStatus.VERIFIED
                    and access.status is AccessStatus.VERIFIED
                    and cls._visible_alignment(witness, current_access, other, access)
                ):
                    matches[other.view].add(AccessStatus.VERIFIED)
                else:
                    matches[other.view].add(AccessStatus.UNKNOWN)
        h, p = matches["H"], matches["P"]
        if AccessStatus.VERIFIED in h and AccessStatus.VERIFIED in p:
            return InferenceNovelty.BOTH
        if any(
            gap.required
            and gap.check
            in (
                MandatoryCheck.HISTORY,
                MandatoryCheck.IDENTITY,
                MandatoryCheck.TIME,
                MandatoryCheck.COUNTEREVIDENCE,
                MandatoryCheck.SCOPE,
            )
            for gap in run.gaps.values()
        ):
            return InferenceNovelty.UNDETERMINED
        unresolved = {AccessStatus.UNKNOWN, AccessStatus.CONDITIONAL}
        if AccessStatus.VERIFIED in h and not p & unresolved:
            return InferenceNovelty.HISTORY
        if AccessStatus.VERIFIED in p and not h & unresolved:
            return InferenceNovelty.CURRENT
        if (
            AccessStatus.VERIFIED in matches["U"]
            and not (h | p) & unresolved
            and {claim_occurrence(c).kind.value for c in witness.claims} == {"current", "confirmed"}
        ):
            return InferenceNovelty.NEW_COMBINATION
        return InferenceNovelty.UNDETERMINED

    @staticmethod
    def _target_key(target: RecommendationTarget) -> object:
        if target.linked_extent is not None:
            return target.linked_extent
        assert target.combined is not None
        return target.combined.output_id, target.combined.content_digest

    @classmethod
    def _synthesis(
        cls, findings: tuple[RiskFinding, ...], global_gap: bool, gap_targets: set[object]
    ) -> tuple[TargetRecommendation, ...]:
        by_target = defaultdict(list)
        for item in findings:
            by_target[cls._target_key(item.target)].append(item)
        decisions = []
        for key, items in by_target.items():
            existing_grades = {
                item.existing_output_grade
                for item in items
                if item.existing_output_grade is not None
            }
            existing_grade = next(iter(existing_grades)) if len(existing_grades) == 1 else None
            confirmed = [
                item
                for item in items
                if item.recommended_grade is not None
                and (
                    existing_grade is None
                    or _GRADE[item.recommended_grade] > _GRADE[existing_grade]
                )
            ]
            winner = (
                max(confirmed, key=lambda item: _GRADE[item.recommended_grade])
                if confirmed
                else items[0]
            )
            unresolved = (
                global_gap
                or key in gap_targets
                or len(existing_grades) > 1
                or any(
                    item.recommendation is RecommendationStatus.REVIEW_REQUIRED for item in items
                )
            )
            status = (
                RecommendationStatus.REVIEW_REQUIRED
                if unresolved
                else RecommendationStatus.RECOMMEND
                if confirmed
                else RecommendationStatus.NO_UPLIFT
            )
            applicable = confirmed or items
            decisions.append(
                TargetRecommendation(
                    target=winner.target,
                    status=status,
                    original_grade=winner.original_grade,
                    existing_output_grade=existing_grade,
                    recommended_grade=winner.recommended_grade
                    if status is RecommendationStatus.RECOMMEND
                    else None,
                    reasons=tuple(dict.fromkeys(item.reason for item in applicable)),
                    policy_rules=tuple(
                        dict.fromkeys(
                            item.policy_rule for item in applicable if item.policy_rule is not None
                        )
                    ),
                )
            )
        return tuple(decisions)

    @staticmethod
    def _clauses(policy, findings, global_gap, gap_provisions) -> tuple[ClauseAssessment, ...]:
        applicable = {item.reason.provision for item in policy.rules}
        clauses = []
        for reason in (_LINK, _IMPACT):
            incomplete = global_gap or reason in gap_provisions
            items = [item for item in findings if item.reason.provision is reason]
            statuses = {item.condition for item in items}
            if reason not in applicable:
                condition = ClauseCondition.NOT_APPLICABLE
            elif ClauseCondition.MET in statuses:
                condition = ClauseCondition.MET
            elif incomplete or ClauseCondition.UNDETERMINED in statuses:
                condition = ClauseCondition.UNDETERMINED
            else:
                condition = ClauseCondition.NOT_MET
            if any(item.recommendation is RecommendationStatus.RECOMMEND for item in items):
                recommendation = RecommendationStatus.RECOMMEND
            elif (
                (incomplete and reason in applicable)
                or condition is ClauseCondition.UNDETERMINED
                or any(
                    item.recommendation is RecommendationStatus.REVIEW_REQUIRED for item in items
                )
            ):
                recommendation = RecommendationStatus.REVIEW_REQUIRED
            else:
                recommendation = RecommendationStatus.NO_UPLIFT
            clauses.append(
                ClauseAssessment(
                    reason=_provision_reason(reason),
                    condition=condition,
                    recommendation=recommendation,
                )
            )
        return tuple(clauses)

    def _result(self, run: _Run, semantic_signal: bool = False) -> RiskAssessmentResult:
        findings = []
        novelty_limited = False
        for item, witness, rule in run.findings:
            if not novelty_limited:
                try:
                    novelty = self._novelty(run, witness, rule)
                    item = item.model_copy(update={"recipient_novelty": novelty})
                except AssessmentLimitError as exc:
                    run.gap(MandatoryCheck.VISIBILITY, str(exc))
                    novelty_limited = True
            findings.append(item)
        gaps = tuple(gap for gap in run.gaps.values() if gap.required)
        global_gap = any(gap.target is None for gap in gaps)
        gap_targets = {self._target_key(gap.target) for gap in gaps if gap.target is not None}
        gap_provisions = {gap.reason_provision for gap in gaps if gap.reason_provision is not None}
        if gaps:
            findings = [
                item.model_copy(
                    update={
                        "recommendation": RecommendationStatus.REVIEW_REQUIRED,
                        "risk": RiskStatus.UNEVALUATED
                        if item.risk is RiskStatus.NONE_IN_SCOPE
                        else item.risk,
                    }
                )
                if item.recommendation is RecommendationStatus.NO_UPLIFT
                and (global_gap or self._target_key(item.target) in gap_targets)
                else item
                for item in findings
            ]
        findings = tuple(findings)
        risks = {item.risk for item in findings}
        risk = (
            RiskStatus.CONFIRMED
            if RiskStatus.CONFIRMED in risks
            else RiskStatus.POTENTIAL
            if RiskStatus.POTENTIAL in risks or semantic_signal
            else RiskStatus.UNEVALUATED
            if gaps
            else RiskStatus.NONE_IN_SCOPE
        )
        coverage = (
            CoverageStatus.COMPLETE
            if not gaps
            else CoverageStatus.PARTIAL
            if findings or run.rejected or run.classifications or semantic_signal
            else CoverageStatus.FAILED
        )
        dependencies = tuple(
            dict.fromkeys(
                (
                    run.snapshot.approval,
                    run.snapshot.route,
                    *(
                        reference
                        for item in findings
                        for alternative in item.alternatives
                        for reference in alternative
                    ),
                )
            )
        )
        return RiskAssessmentResult(
            assessment_id=uuid4(),
            binding=run.snapshot.binding,
            policy=run.snapshot.policy.issuance.reference,
            evaluated_at=run.snapshot.verified_at,
            expires_at=run.expires_at,
            classifications=tuple(run.classifications.values()),
            findings=findings,
            coverage=coverage,
            gaps=tuple(run.gaps.values()),
            dependencies=dependencies,
            costs=run.budget.costs(),
            risk=risk,
            clauses=self._clauses(run.policy, findings, global_gap, gap_provisions),
            recommendations=self._synthesis(findings, global_gap, gap_targets),
            rejected_proofs=tuple(run.rejected),
        )

    def _stale(
        self, run: _Run, reason: str = "assessment-snapshot-changed"
    ) -> RiskAssessmentResult:
        run.findings.clear()
        run.rejected.clear()
        run.classifications.clear()
        run.gap(MandatoryCheck.ISSUANCE, reason, status=CheckStatus.FAILED)
        return self._result(run)

    @contextmanager
    def _registration(self, occurrence: ExposureOccurrence) -> Iterator[_Publication]:
        with self._lock:
            self._reap_released()
            publication = self._publications.setdefault(occurrence, _Publication())
            publication.in_flight += 1
        try:
            yield publication
        finally:
            with self._lock:
                publication.in_flight -= 1
                if not publication.in_flight and (
                    publication.latest is None or publication.latest() is None
                ):
                    del self._publications[occurrence]

    def _reap_released(self) -> None:
        # Process the backlog present at entry so concurrent collection cannot extend this pass.
        for _ in range(self._released.qsize()):
            try:
                identifier, reference = self._released.get_nowait()
            except Empty:
                break
            issued = self._issued.get(identifier)
            if issued is None or issued.assessment is not reference:
                continue
            del self._issued[identifier]
            occurrence = issued.snapshot.binding.current
            publication = self._publications.get(occurrence)
            if publication is not None and publication.latest is reference:
                publication.latest = None
                # An open CAS still needs to see the publication's revision after collection.
                if not publication.in_flight:
                    del self._publications[occurrence]

    def _issue(
        self,
        result: RiskAssessmentResult,
        source: HybridInferenceResult,
        run: _Run,
        previous_revision: object | None,
    ) -> bool:
        identifier = id(result)
        snapshot = run.snapshot
        occurrence = snapshot.binding.current
        enqueue_release = self._released.put

        def clear(reference: ReferenceType[RiskAssessmentResult]) -> None:
            enqueue_release((identifier, reference))

        reference = ref(result, clear)
        issued = _Issued(reference, source, snapshot)
        revision = object()

        def publish() -> bool:
            with self._lock:
                publication = self._publications[occurrence]
                if publication.revision is not previous_revision:
                    return False
                now = self._ledger._now()
                if not result.evaluated_at <= now < result.expires_at:
                    raise EvidenceVerificationError("assessment expired before registration")
                run.budget.check_time()
                self._issued[identifier] = issued
                publication.latest = reference
                publication.revision = revision
                return True

        # Acquire the ledger before the registry. Authority lookups run outside both locks.
        return self._ledger._seal_assessment(snapshot, result, publish)
