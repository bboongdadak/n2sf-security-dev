from __future__ import annotations

import hmac
from dataclasses import dataclass, field
from secrets import token_bytes
from threading import Lock
from uuid import UUID, uuid4

from security_engine.core.models import (
    AnalysisResult,
    AnalysisStatus,
    BaseSchema,
    CoverageIssue,
    CoverageStatus,
    CrossInputEntityReference,
    EntityEvidenceKind,
    EvidenceReference,
    EvidenceSnapshot,
    EvidenceStoreLimits,
    ExposureEvent,
    ExposureReceipt,
    ExposureRecord,
    ExposureState,
    InputData,
    PendingExposure,
    Reservation,
    ResolvedEntityEvidence,
    ResolvedEvidence,
    ScopeKey,
    SnapshotToken,
    StatementOrigin,
)


class EvidenceStoreError(ValueError):
    """A rejected evidence store operation with a fixed diagnostic message."""


@dataclass(frozen=True, slots=True)
class _Cost:
    bytes_used: int = 0
    entities: int = 0
    statements: int = 0

    def __add__(self, other: _Cost) -> _Cost:
        return _Cost(
            self.bytes_used + other.bytes_used,
            self.entities + other.entities,
            self.statements + other.statements,
        )

    def __sub__(self, other: _Cost) -> _Cost:
        return _Cost(
            self.bytes_used - other.bytes_used,
            self.entities - other.entities,
            self.statements - other.statements,
        )


@dataclass(frozen=True, slots=True)
class _Payload:
    input_id: UUID
    input_digest: bytes = field(repr=False)
    analysis_id: UUID | None
    analysis_digest: bytes | None = field(repr=False)
    cost: _Cost


@dataclass(slots=True)
class _Operation:
    receipt: ExposureReceipt
    request_id: UUID
    owner_id: UUID | None = field(default=None, repr=False)
    misroute_reported: bool = False


@dataclass(slots=True)
class _Partition:
    issues: set[CoverageIssue]
    version: int = 0
    sequence: int = 0
    active_operation_id: UUID | None = None
    operations: dict[UUID, _Operation] = field(default_factory=dict)
    events: dict[UUID, tuple[bytes, ExposureReceipt]] = field(default_factory=dict, repr=False)
    input_digests: dict[UUID, bytes] = field(default_factory=dict, repr=False)
    analysis_digests: dict[UUID, bytes] = field(default_factory=dict, repr=False)
    unknown: dict[UUID, ExposureReceipt] = field(default_factory=dict)
    history: dict[UUID, tuple[ExposureRecord, _Cost]] = field(default_factory=dict, repr=False)
    history_cost: _Cost = field(default_factory=_Cost)


_ANALYSIS_ISSUES = {
    None: CoverageIssue.ANALYSIS_MISSING,
    AnalysisStatus.PARTIAL: CoverageIssue.ANALYSIS_PARTIAL,
    AnalysisStatus.FAILED: CoverageIssue.ANALYSIS_FAILED,
}


class InMemoryEvidenceStore:
    """Store verified exposure metadata and source evidence inside one trusted process.

    Scope and event authority are verified by the caller. Reservation coordinates
    the history version and attempt ownership inside this store.
    """

    def __init__(
        self,
        limits: EvidenceStoreLimits | None = None,
        *,
        initial_history_known_empty: bool = False,
    ) -> None:
        if type(initial_history_known_empty) is not bool:
            raise TypeError("initial history continuity must be specified as a boolean")
        self._limits = (
            EvidenceStoreLimits() if limits is None else EvidenceStoreLimits.model_validate(limits)
        )
        self._initial_issues = (
            frozenset()
            if initial_history_known_empty
            else frozenset({CoverageIssue.HISTORY_UNVERIFIED})
        )
        self._epoch = uuid4()
        self._digest_key = token_bytes(32)
        self._lock = Lock()
        self._partitions: dict[ScopeKey, _Partition] = {}

    def stage(self, pending: PendingExposure) -> ExposureReceipt:
        pending = PendingExposure.model_validate(pending)
        event_digest = self._digest(self._serialized(pending))
        payload = self._prepare_payload(pending.input, pending.analysis)
        with self._lock:
            part = self._partitions.get(pending.scope)
            if part is not None:
                replay = self._replay(part, pending.event_id, event_digest)
                if replay is not None:
                    return replay
                if pending.operation_id in part.operations:
                    raise EvidenceStoreError("operation ID is already in use")
                self._check_payload_ids(part, payload)
            if not self._fits(payload.cost):
                raise EvidenceStoreError("candidate exceeds the evidence storage limit")
            if part is None:
                part = self._create_partition(pending.scope)
            if len(part.operations) >= self._limits.max_operations_per_scope:
                self._add_gap(part, CoverageIssue.STORAGE_LIMIT)
                raise EvidenceStoreError("scope operation ledger is full")

            receipt = ExposureReceipt(
                event_id=pending.event_id,
                operation_id=pending.operation_id,
                scope=pending.scope,
                observed_at=pending.observed_at,
                sequence=part.sequence + 1,
                state=ExposureState.PENDING,
                candidate_input_id=payload.input_id,
                candidate_analysis_id=payload.analysis_id,
                candidate_analysis_status=pending.analysis.status if pending.analysis else None,
            )
            part.operations[pending.operation_id] = _Operation(
                receipt=receipt, request_id=pending.input.context.request_id
            )
            self._remember_payload(part, payload)
            self._remember_event(part, event_digest, receipt)
            return receipt.model_copy(deep=True)

    def snapshot(self, scope: ScopeKey | None) -> EvidenceSnapshot:
        if scope is None:
            return EvidenceSnapshot(
                token=None,
                issues=(CoverageIssue.UNVERIFIED_SCOPE,),
                coverage=CoverageStatus.FAILED,
            )
        scope = ScopeKey.model_validate(scope)
        with self._lock:
            part = self._partitions.get(scope)
            if part is None:
                if len(self._partitions) == self._limits.max_scopes:
                    return EvidenceSnapshot(
                        token=None,
                        issues=(CoverageIssue.STORAGE_LIMIT,),
                        coverage=CoverageStatus.FAILED,
                    )
                return self._snapshot(scope, _Partition(issues=set(self._initial_issues)))
            return self._snapshot(scope, part)

    def snapshot_is_current(
        self, token: SnapshotToken, *, pending: PendingExposure | None = None
    ) -> bool:
        """Check a snapshot and optionally the exact still-pending staged attempt."""
        token = SnapshotToken.model_validate(token)
        if pending is not None:
            pending = PendingExposure.model_validate(pending)
            if pending.scope != token.scope:
                return False
            pending_digest = self._digest(self._serialized(pending))
        with self._lock:
            if token.epoch != self._epoch:
                return False
            part = self._partitions.get(token.scope)
            if part is None:
                return (
                    pending is None
                    and token.version == 0
                    and len(self._partitions) < self._limits.max_scopes
                )
            if token.version != part.version:
                return False
            if pending is None:
                return True
            operation = part.operations.get(pending.operation_id)
            staged = part.events.get(pending.event_id)
            return (
                operation is not None
                and operation.receipt.state is ExposureState.PENDING
                and staged is not None
                and staged[1].operation_id == pending.operation_id
                and hmac.compare_digest(staged[0], pending_digest)
            )

    def reserve(
        self, scope: ScopeKey, operation_id: UUID, expected_token: SnapshotToken
    ) -> Reservation:
        scope = ScopeKey.model_validate(scope)
        expected_token = SnapshotToken.model_validate(expected_token)
        with self._lock:
            part, operation = self._find_operation(scope, operation_id)
            self._require_current_token(scope, part, expected_token)
            if part.active_operation_id is not None or part.unknown:
                raise EvidenceStoreError("scope already has an unresolved attempt")
            if operation.receipt.state is not ExposureState.PENDING:
                raise EvidenceStoreError("only a pending operation can be reserved")
            reservation = Reservation(
                epoch=self._epoch, scope=scope, operation_id=operation_id, owner_id=uuid4()
            )
            operation.owner_id = reservation.owner_id
            part.active_operation_id = operation_id
            part.version += 1
            return reservation

    def record(
        self, event: ExposureEvent, reservation: Reservation | None = None
    ) -> ExposureReceipt:
        event = ExposureEvent.model_validate(event)
        event_digest = self._digest(self._serialized(event))
        with self._lock:
            part = self._partitions.get(event.scope)
            if part is None:
                raise EvidenceStoreError("operation is unavailable")
            replay = self._replay(part, event.event_id, event_digest)
            if replay is not None:
                return replay
            _, operation = self._find_operation(event.scope, event.operation_id)
            self._validate_transition(part, operation, event, reservation)

            actual_input = event.actual_input if event.actual_scope == event.scope else None
            actual_analysis = event.actual_analysis if actual_input is not None else None
            mismatched_scope = event.actual_scope if event.actual_scope != event.scope else None
            if actual_input is not None:
                if actual_input.context.request_id != operation.request_id:
                    raise EvidenceStoreError("actual input does not match the staged request")
                payload = self._prepare_payload(actual_input, actual_analysis)
                self._check_payload_ids(part, payload)
            else:
                payload = None
            previous = operation.receipt
            receipt = ExposureReceipt(
                event_id=event.event_id,
                operation_id=event.operation_id,
                scope=event.scope,
                observed_at=event.observed_at,
                sequence=part.sequence + 1,
                state=ExposureState.DELIVERY_UNKNOWN
                if mismatched_scope is not None
                else event.state,
                candidate_input_id=previous.candidate_input_id,
                candidate_analysis_id=previous.candidate_analysis_id,
                candidate_analysis_status=previous.candidate_analysis_status,
                actual_input_id=payload.input_id if payload else None,
                actual_analysis_id=payload.analysis_id if payload else None,
                actual_analysis_status=actual_analysis.status if actual_analysis else None,
            )
            if payload is not None and actual_input is not None:
                record = ExposureRecord(
                    receipt=receipt, input=actual_input, analysis=actual_analysis
                )
                self._retain(part, record, payload.cost)
                self._remember_payload(part, payload)
            if mismatched_scope is not None:
                part.issues.add(CoverageIssue.ROUTE_MISMATCH)
                self._mark_actual_scope_gap(mismatched_scope)
                operation.misroute_reported = True
            self._apply_outcome(part, operation, receipt)
            self._remember_event(part, event_digest, receipt)
            return receipt.model_copy(deep=True)

    def mark_history_lost(self, scope: ScopeKey) -> None:
        scope = ScopeKey.model_validate(scope)
        with self._lock:
            part = self._partitions.get(scope)
            if part is None:
                part = self._create_partition(scope)
            self._add_gap(part, CoverageIssue.HISTORY_LOST)

    def operation(self, scope: ScopeKey, operation_id: UUID) -> ExposureReceipt:
        scope = ScopeKey.model_validate(scope)
        with self._lock:
            _, operation = self._find_operation(scope, operation_id)
            return operation.receipt.model_copy(deep=True)

    def resolve(
        self, scope: ScopeKey, reference: EvidenceReference, token: SnapshotToken
    ) -> ResolvedEvidence:
        scope = ScopeKey.model_validate(scope)
        reference = EvidenceReference.model_validate(reference)
        token = SnapshotToken.model_validate(token)
        with self._lock:
            record, analysis = self._require_evidence(scope, reference, token)
            for statement in analysis.statements:
                if (
                    statement.statement_id == reference.statement_id
                    and statement.origin is StatementOrigin.EXTRACTED
                ):
                    return ResolvedEvidence(
                        reference=reference,
                        receipt=record.receipt,
                        input=record.input,
                        statement=statement,
                    )
            raise EvidenceStoreError("evidence reference is unavailable")

    def resolve_entity(
        self, scope: ScopeKey, reference: CrossInputEntityReference, token: SnapshotToken
    ) -> ResolvedEntityEvidence:
        scope = ScopeKey.model_validate(scope)
        reference = CrossInputEntityReference.model_validate(reference)
        token = SnapshotToken.model_validate(token)
        if reference.kind is not EntityEvidenceKind.CONFIRMED:
            raise EvidenceStoreError("evidence reference is unavailable")
        with self._lock:
            record, analysis = self._require_evidence(scope, reference, token)
            for entity in analysis.entities:
                if entity.entity_id == reference.entity_id:
                    mention_ids = set(entity.mention_ids)
                    return ResolvedEntityEvidence(
                        reference=reference,
                        receipt=record.receipt,
                        input=record.input,
                        entity=entity,
                        mentions=tuple(
                            mention
                            for mention in analysis.mentions
                            if mention.mention_id in mention_ids
                        ),
                    )
            raise EvidenceStoreError("evidence reference is unavailable")

    def _require_evidence(
        self,
        scope: ScopeKey,
        reference: EvidenceReference | CrossInputEntityReference,
        token: SnapshotToken,
    ) -> tuple[ExposureRecord, AnalysisResult]:
        part = self._partitions.get(scope)
        if part is None or reference.scope != scope:
            raise EvidenceStoreError("evidence reference is unavailable")
        self._require_current_token(scope, part, token)
        retained = part.history.get(reference.operation_id)
        if retained is None:
            raise EvidenceStoreError("evidence reference is unavailable")
        record, _ = retained
        analysis = record.analysis
        if (
            record.input.input_id != reference.input_id
            or analysis is None
            or analysis.metadata.analysis_id != reference.analysis_id
        ):
            raise EvidenceStoreError("evidence reference is unavailable")
        return record, analysis

    def _snapshot(self, scope: ScopeKey, part: _Partition) -> EvidenceSnapshot:
        confirmed = tuple(record for record, _ in part.history.values())
        issues = set(part.issues)
        if part.unknown:
            issues.add(CoverageIssue.DELIVERY_UNKNOWN)
        if part.active_operation_id is not None:
            issues.add(CoverageIssue.RESERVATION_ACTIVE)

        has_evidence = False
        for record in confirmed:
            issue = _ANALYSIS_ISSUES.get(record.receipt.actual_analysis_status)
            if issue is not None:
                issues.add(issue)
            analysis = record.analysis
            if analysis is not None and (
                analysis.mentions or analysis.entities or analysis.statements
            ):
                has_evidence = True
        if not issues:
            coverage = CoverageStatus.COMPLETE
        else:
            coverage = CoverageStatus.PARTIAL if has_evidence else CoverageStatus.FAILED
        return EvidenceSnapshot(
            token=SnapshotToken(epoch=self._epoch, scope=scope, version=part.version),
            confirmed=confirmed,
            delivery_unknown=tuple(part.unknown.values()),
            issues=tuple(sorted(issues)),
            coverage=coverage,
        )

    def _validate_transition(
        self,
        part: _Partition,
        operation: _Operation,
        event: ExposureEvent,
        reservation: Reservation | None,
    ) -> None:
        previous = operation.receipt.state
        if previous is ExposureState.DELIVERY_UNKNOWN:
            if event.state is not ExposureState.SENT_CONFIRMED:
                raise EvidenceStoreError("unknown delivery requires a trusted confirmation")
            if event.actual_scope != event.scope and operation.misroute_reported:
                raise EvidenceStoreError("a different recipient has already been reported")
        elif previous is not ExposureState.PENDING:
            raise EvidenceStoreError("operation outcome is already recorded")
        elif part.active_operation_id != event.operation_id:
            if event.state is ExposureState.BLOCKED and reservation is None:
                return
            raise EvidenceStoreError("operation does not own an active reservation")
        if reservation is None:
            raise EvidenceStoreError("recording this outcome requires the original reservation")
        reservation = Reservation.model_validate(reservation)
        if (
            reservation.epoch != self._epoch
            or reservation.scope != event.scope
            or reservation.operation_id != event.operation_id
            or reservation.owner_id != operation.owner_id
        ):
            raise EvidenceStoreError("reservation does not match the operation owner")

    @staticmethod
    def _apply_outcome(part: _Partition, operation: _Operation, receipt: ExposureReceipt) -> None:
        operation.receipt = receipt
        was_active = part.active_operation_id == receipt.operation_id
        if was_active:
            part.active_operation_id = None
        if receipt.state is ExposureState.DELIVERY_UNKNOWN:
            part.unknown[receipt.operation_id] = receipt
        else:
            part.unknown.pop(receipt.operation_id, None)
        if was_active or receipt.state is not ExposureState.BLOCKED:
            part.version += 1

    def _find_operation(self, scope: ScopeKey, operation_id: UUID) -> tuple[_Partition, _Operation]:
        part = self._partitions.get(scope)
        if part is None:
            raise EvidenceStoreError("operation is unavailable")
        operation = part.operations.get(operation_id)
        if operation is None:
            raise EvidenceStoreError("operation is unavailable")
        return part, operation

    def _create_partition(self, scope: ScopeKey) -> _Partition:
        if len(self._partitions) >= self._limits.max_scopes:
            raise EvidenceStoreError("scope storage limit is reached")
        part = _Partition(issues=set(self._initial_issues))
        self._partitions[scope] = part
        return part

    def _mark_actual_scope_gap(self, scope: ScopeKey) -> None:
        part = self._partitions.get(scope)
        if part is None:
            if len(self._partitions) >= self._limits.max_scopes:
                return
            part = self._create_partition(scope)
        part.issues.update((CoverageIssue.ROUTE_MISMATCH, CoverageIssue.HISTORY_LOST))
        part.version += 1

    def _require_current_token(
        self, scope: ScopeKey, part: _Partition, token: SnapshotToken
    ) -> None:
        if token.epoch != self._epoch or token.scope != scope or token.version != part.version:
            raise EvidenceStoreError("scope snapshot is stale or unavailable")

    @staticmethod
    def _add_gap(part: _Partition, issue: CoverageIssue) -> None:
        if issue not in part.issues:
            part.issues.add(issue)
            part.version += 1

    def _prepare_payload(self, source: InputData, analysis: AnalysisResult | None) -> _Payload:
        source_bytes = self._serialized(source)
        analysis_bytes = self._serialized(analysis) if analysis is not None else b""
        return _Payload(
            input_id=source.input_id,
            input_digest=self._digest(source_bytes),
            analysis_id=analysis.metadata.analysis_id if analysis else None,
            analysis_digest=self._digest(analysis_bytes) if analysis else None,
            cost=_Cost(
                len(source_bytes) + len(analysis_bytes),
                len(analysis.entities) if analysis else 0,
                len(analysis.statements) if analysis else 0,
            ),
        )

    def _fits(self, cost: _Cost) -> bool:
        return (
            cost.bytes_used <= self._limits.max_bytes_per_scope
            and cost.entities <= self._limits.max_entities_per_scope
            and cost.statements <= self._limits.max_statements_per_scope
        )

    def _retain(self, part: _Partition, record: ExposureRecord, cost: _Cost) -> None:
        if not self._fits(cost):
            part.issues.update((CoverageIssue.STORAGE_LIMIT, CoverageIssue.HISTORY_LOST))
            return
        while len(part.history) >= self._limits.max_inputs_per_scope or not self._fits(
            part.history_cost + cost
        ):
            oldest = next(iter(part.history))
            _, forgotten_cost = part.history.pop(oldest)
            part.history_cost -= forgotten_cost
            part.issues.update((CoverageIssue.STORAGE_LIMIT, CoverageIssue.HISTORY_LOST))
        part.history[record.receipt.operation_id] = record, cost
        part.history_cost += cost

    @staticmethod
    def _check_payload_ids(part: _Partition, payload: _Payload) -> None:
        if part.input_digests.get(payload.input_id, payload.input_digest) != payload.input_digest:
            raise EvidenceStoreError("input ID already refers to a different snapshot")
        if payload.analysis_id is not None:
            existing = part.analysis_digests.get(payload.analysis_id, payload.analysis_digest)
            if existing != payload.analysis_digest:
                raise EvidenceStoreError("analysis ID already refers to a different result")

    @staticmethod
    def _remember_payload(part: _Partition, payload: _Payload) -> None:
        part.input_digests[payload.input_id] = payload.input_digest
        if payload.analysis_id is not None and payload.analysis_digest is not None:
            part.analysis_digests[payload.analysis_id] = payload.analysis_digest

    @staticmethod
    def _replay(part: _Partition, event_id: UUID, event_digest: bytes) -> ExposureReceipt | None:
        existing = part.events.get(event_id)
        if existing is None:
            return None
        digest, receipt = existing
        if digest != event_digest:
            raise EvidenceStoreError("event ID already refers to a different event")
        return receipt.model_copy(deep=True)

    @staticmethod
    def _remember_event(part: _Partition, event_digest: bytes, receipt: ExposureReceipt) -> None:
        part.sequence = receipt.sequence
        part.events[receipt.event_id] = event_digest, receipt

    @staticmethod
    def _serialized(model: BaseSchema) -> bytes:
        return model.model_dump_json().encode("utf-8")

    def _digest(self, content: bytes) -> bytes:
        return hmac.digest(self._digest_key, content, "sha256")
