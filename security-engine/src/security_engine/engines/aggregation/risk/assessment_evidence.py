"""Index the active evidence by exact participant, policy and proof output."""

from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from security_engine.core.models.identity import CrossInputEntityReference, EntityEvidenceKind

from .._graph_models import GraphClaim
from .ledger import (
    AssessmentEvidence,
    ExtentAttestation,
    InMemorySyntheticLedger,
    LedgerRecord,
    _deadline,
)
from .models import (
    AccessKind,
    AccessStatus,
    AccessVisibility,
    ClassificationCheck,
    ClassificationEvidence,
    CombinationOutputReference,
    ExposureOccurrence,
    ExposureStatus,
    ExtentBinding,
    ExtentKind,
    ImpactEvidence,
    InstitutionPolicySnapshot,
    LedgerReference,
    OccurrenceKind,
    PolicyRule,
    RecipientAccessEvidence,
    RecommendationTarget,
    SecurityGrade,
    TargetCriterionEvidence,
    TargetCriterionPurpose,
    ValidityWindow,
)
from .proofs import ProofWitness


def claim_occurrence(claim: GraphClaim) -> ExposureOccurrence:
    source = claim.source
    return ExposureOccurrence(
        kind=OccurrenceKind.CURRENT
        if source.kind is EntityEvidenceKind.PENDING
        else (OccurrenceKind.CONFIRMED),
        scope=source.scope,
        operation_id=source.operation_id,
        event_id=source.event_id,
        input_id=source.input_id,
        analysis_id=source.analysis_id,
    )


@dataclass(frozen=True, slots=True)
class ProofAccess:
    status: AccessStatus
    exposure: ExposureStatus
    references: tuple[LedgerReference, ...]
    visible_keys: dict[CrossInputEntityReference, frozenset[str]]
    assertions: tuple[UUID, ...] = ()


class EvidenceIndex:
    def __init__(
        self,
        source: AssessmentEvidence,
        policy: InstitutionPolicySnapshot,
        charge: Callable[[int], None],
    ) -> None:
        self.policy = policy
        self.charge = charge
        self._claims = defaultdict(set)
        self._equivalent = defaultdict(set)
        self._attestations = defaultdict(list)
        self._classifications = defaultdict(list)
        self._access = defaultdict(list)
        self._impact = defaultdict(list)
        self._criteria = defaultdict(list)
        self._by_reference: dict[LedgerReference, LedgerRecord] = {}
        self._windows = source.windows
        for record in source.extent_attestations:
            charge(1)
            evidence = record.value
            assert isinstance(evidence, ExtentAttestation)
            binding = evidence.binding
            extent = binding.extent
            self._attestations[binding].append(record.issuance.reference)
            self._equivalent[binding.original_key].add(extent)
            self._equivalent[binding.substantive_key].add(extent)
            if extent.kind is ExtentKind.CLAIM:
                self._claims[binding.occurrence, extent.statement_id, extent.spans].add(binding)
        for record, status in source.classifications:
            charge(1)
            evidence = record.value
            assert isinstance(evidence, ClassificationEvidence)
            self._classifications[evidence.extent].append((record, status))
        for record in source.records:
            charge(1)
            evidence = record.value
            if isinstance(evidence, RecipientAccessEvidence):
                self._access[evidence.occurrence, evidence.extent].append(record)
            elif isinstance(evidence, ImpactEvidence):
                self._impact[evidence.context.standard, evidence.context.subject_id].append(record)
            elif isinstance(evidence, TargetCriterionEvidence):
                self._criteria[evidence.target, evidence.proof].append(record)
        for record in (
            *source.extent_attestations,
            *source.records,
            *(item for item, _ in source.classifications),
        ):
            charge(1)
            self._by_reference[record.issuance.reference] = record

    def participants(self, witness: ProofWitness) -> tuple[ExtentBinding, ...] | None:
        bindings = []
        for claim in witness.claims:
            self.charge(1)
            occurrence = claim_occurrence(claim)
            candidates = self._claims.get(
                (occurrence, claim.statement.statement_id, claim.statement.source_spans), ()
            )
            if len(candidates) != 1:
                return None
            bindings.extend(candidates)
        return tuple(dict.fromkeys(bindings))

    def classification(self, binding: ExtentBinding) -> ClassificationCheck:
        equivalent = (
            self._equivalent[binding.original_key] | self._equivalent[binding.substantive_key]
        )
        candidates = []
        for extent in equivalent:
            records = self._classifications[extent]
            self.charge(1 + len(records) * max(1, len(self.policy.criteria)))
            candidates.extend(records)
        return InMemorySyntheticLedger.assess_classification(binding, self.policy, candidates)

    def impact(self, rule: PolicyRule) -> tuple[LedgerRecord, ...]:
        return tuple(self._impact[rule.comparison, rule.protected_subject])

    def target(
        self, rule: PolicyRule, target: RecommendationTarget, output: CombinationOutputReference
    ) -> tuple[tuple[LedgerReference, ...], tuple[LedgerReference, ...], frozenset[SecurityGrade]]:
        qualification, existing, grades = [], [], set()
        for record in self._criteria[target, output]:
            self.charge(1)
            evidence = record.value
            assert isinstance(evidence, TargetCriterionEvidence)
            grade = evidence.basis.official.classification_grade
            assert grade is not None
            reference = record.issuance.reference
            if evidence.purpose is TargetCriterionPurpose.EXISTING_CLASSIFICATION:
                if evidence.classification_policy in self.policy.classification_policies:
                    grades.add(grade)
                    existing.append(reference)
            elif (
                grade is rule.target_grade
                and evidence.basis.institution_criterion == rule.target_criterion
            ):
                qualification.append(reference)
        return tuple(qualification), tuple(existing), frozenset(grades)

    def attestation_refs(
        self, participants: tuple[ExtentBinding, ...]
    ) -> tuple[LedgerReference, ...]:
        return tuple(
            reference for binding in participants for reference in self._attestations[binding]
        )

    def record(self, reference: LedgerReference) -> LedgerRecord:
        self.charge(1)
        return self._by_reference[reference]

    def validity(self, reference: LedgerReference) -> ValidityWindow:
        record = self.record(reference)
        value = record.value
        window = self._windows[reference]
        if isinstance(value, RecipientAccessEvidence):
            return ValidityWindow(
                starts_at=max(window.starts_at, value.observed_at),
                ends_at=min(window.ends_at, _deadline(value.observed_at, value.freshness_seconds)),
            )
        return window

    def _access_for(
        self, binding: ExtentBinding, rule: PolicyRule, *, retained: bool
    ) -> tuple[
        AccessStatus,
        tuple[LedgerReference, ...],
        dict[CrossInputEntityReference, dict[str, LedgerReference]],
    ]:
        refs, conditional, excluded = [], [], []
        keys = defaultdict(dict)
        excluded_keys = {}
        current = binding.occurrence.kind is OccurrenceKind.CURRENT
        relevant = (
            *self._access[binding.occurrence, binding.extent],
            *self._access[None, binding.extent],
        )
        for record in relevant:
            self.charge(1)
            item = record.value
            assert isinstance(item, RecipientAccessEvidence)
            reference = record.issuance.reference
            if item.kind is AccessKind.JOIN_KEY:
                entity = item.join_entity
                if (
                    entity is None
                    or item.kind not in rule.access_kinds
                    or not (current or retained)
                ):
                    continue
                if item.visibility is AccessVisibility.EXCLUDED:
                    excluded_keys[entity] = reference
                elif item.visibility is AccessVisibility.AVAILABLE:
                    self.charge(len(item.means))
                    keys[entity].update(dict.fromkeys(item.means, reference))
                continue
            if item.kind is not AccessKind.ISOLATION and item.kind not in rule.access_kinds:
                continue
            if item.visibility is AccessVisibility.EXCLUDED:
                excluded.append(reference)
                continue
            if (
                item.occurrence != binding.occurrence
                or item.visibility is not AccessVisibility.AVAILABLE
            ):
                continue
            if current and item.kind is AccessKind.CURRENT_ASSUMPTION:
                refs.append(reference)
            elif (
                not current
                and retained
                and item.kind in (AccessKind.RETENTION, AccessKind.AUXILIARY)
            ):
                refs.append(reference)
            elif not current and item.kind is AccessKind.CONFIRMED_EXPOSURE:
                conditional.append(reference)
        if excluded:
            if refs or conditional or keys:
                return AccessStatus.UNKNOWN, tuple((*refs, *conditional, *excluded)), {}
            return AccessStatus.EXCLUDED, tuple(excluded), {}
        if refs:
            for entity, reference in excluded_keys.items():
                refs.append(reference)
                refs.extend(keys.pop(entity, {}).values())
            return AccessStatus.VERIFIED, tuple(refs), keys
        if conditional:
            return AccessStatus.CONDITIONAL, tuple(conditional), {}
        return AccessStatus.UNKNOWN, (), {}

    def access(
        self,
        witness: ProofWitness,
        participants: tuple[ExtentBinding, ...],
        rule: PolicyRule,
        now: datetime,
    ) -> ProofAccess:
        references, statuses = [], []
        key_maps = defaultdict(dict)
        occurred_at = {
            claim.source.operation_id: claim.source.observed_at for claim in witness.claims
        }
        endpoints = defaultdict(set)
        for claim in witness.claims:
            occurrence = claim_occurrence(claim)
            for entity in (claim.subject, claim.object_entity):
                if entity is not None:
                    endpoints[occurrence, claim.statement.statement_id].add(entity)
        for binding in participants:
            operation = binding.occurrence.operation_id
            retained = (
                now - occurred_at[operation]
            ).total_seconds() < self.policy.retention_seconds
            status, refs, keys = self._access_for(binding, rule, retained=retained)
            statuses.append(status)
            references.extend(refs)
            if status is AccessStatus.VERIFIED:
                for entity in endpoints[binding.occurrence, binding.extent.statement_id]:
                    key_maps[entity].update(keys.get(entity, {}))
        unique_refs = tuple(dict.fromkeys(references))
        if AccessStatus.EXCLUDED in statuses:
            return ProofAccess(AccessStatus.EXCLUDED, ExposureStatus.EXCLUDED, unique_refs, {})
        if any(status is not AccessStatus.VERIFIED for status in statuses):
            status = (
                AccessStatus.UNKNOWN
                if AccessStatus.UNKNOWN in statuses
                else AccessStatus.CONDITIONAL
            )
            return ProofAccess(status, ExposureStatus.UNCERTAIN, unique_refs, {})
        assertions = []
        for join in witness.join_keys:
            left = key_maps.get(join.left, {})
            right = key_maps.get(join.right, {})
            available = False
            for candidate in join.options:
                self.charge(1)
                right_means = candidate.right_means or candidate.means
                if candidate.means in left and right_means in right:
                    available = True
                    assertions.extend(candidate.assertions)
                    references.extend((left[candidate.means], right[right_means]))
            if not available:
                return ProofAccess(AccessStatus.UNKNOWN, ExposureStatus.UNCERTAIN, unique_refs, {})
        visible_keys = {}
        for entity, known_keys in witness.head_identity_keys:
            self.charge(1 + len(known_keys))
            attested = key_maps.get(entity, {})
            overlap = known_keys.intersection(attested)
            if overlap:
                visible_keys[entity] = frozenset(overlap)
                references.extend(attested[key] for key in sorted(overlap))
        exposure = (
            ExposureStatus.EXPECTED
            if any(item.occurrence.kind is OccurrenceKind.CURRENT for item in participants)
            else ExposureStatus.OBSERVED
        )
        return ProofAccess(
            AccessStatus.VERIFIED,
            exposure,
            tuple(dict.fromkeys(references)),
            visible_keys,
            tuple(dict.fromkeys(assertions)),
        )
