from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, field_validator, model_validator

from .analysis import AnalysisResult
from .base import BaseSchema, NonBlankStr
from .context import InputData
from .enums import AnalysisStatus, InputDirection
from .information import Statement

_ScopeId = Annotated[NonBlankStr, Field(max_length=256)]
_PositiveInt = Annotated[int, Field(gt=0)]


class ScopeKey(BaseSchema):
    organization_id: _ScopeId = Field(repr=False)
    principal_id: _ScopeId = Field(repr=False)
    session_id: _ScopeId = Field(repr=False)
    recipient_scope_id: _ScopeId = Field(repr=False)


class ExposureState(StrEnum):
    PENDING = "pending"
    BLOCKED = "blocked"
    SENT_CONFIRMED = "sent_confirmed"
    DELIVERY_UNKNOWN = "delivery_unknown"


class CoverageIssue(StrEnum):
    UNVERIFIED_SCOPE = "unverified_scope"
    HISTORY_UNVERIFIED = "history_unverified"
    HISTORY_LOST = "history_lost"
    STORAGE_LIMIT = "storage_limit"
    ROUTE_MISMATCH = "route_mismatch"
    DELIVERY_UNKNOWN = "delivery_unknown"
    RESERVATION_ACTIVE = "reservation_active"
    ANALYSIS_MISSING = "analysis_missing"
    ANALYSIS_PARTIAL = "analysis_partial"
    ANALYSIS_FAILED = "analysis_failed"


class CoverageStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"


def _validate_payload(scope: ScopeKey, source: InputData, analysis: AnalysisResult | None) -> None:
    context = source.context
    if context.direction is not InputDirection.INPUT:
        raise ValueError("exposure requires an outbound input snapshot")
    if (
        context.organization_id != scope.organization_id
        or context.principal_id != scope.principal_id
        or context.session_id != scope.session_id
        or context.destination_id is None
    ):
        raise ValueError("input context does not match the verified exposure scope")
    if analysis is not None and analysis.input != source:
        raise ValueError("analysis does not match the exact input snapshot")


class _ExposureEntry(BaseSchema):
    event_id: UUID
    operation_id: UUID
    scope: ScopeKey = Field(repr=False)
    observed_at: AwareDatetime = Field(repr=False)

    @field_validator("observed_at")
    @classmethod
    def _normalize_time(cls, value: datetime) -> datetime:
        try:
            return value.astimezone(UTC)
        except OverflowError:
            raise ValueError("observed time must be representable in UTC") from None


class PendingExposure(_ExposureEntry):
    """A candidate for one outbound attempt, bound to a verified logical recipient."""

    input: InputData = Field(repr=False)
    analysis: AnalysisResult | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _validate_candidate(self) -> Self:
        _validate_payload(self.scope, self.input, self.analysis)
        return self


class ExposureEvent(_ExposureEntry):
    """An outcome supplied by the trusted transmission boundary."""

    state: ExposureState
    actual_scope: ScopeKey | None = Field(default=None, repr=False)
    actual_input: InputData | None = Field(default=None, repr=False)
    actual_analysis: AnalysisResult | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _validate_outcome(self) -> Self:
        if self.state is ExposureState.PENDING:
            raise ValueError("pending exposure requires a candidate event")
        if self.state is ExposureState.SENT_CONFIRMED:
            if self.actual_scope is None:
                raise ValueError("confirmation requires a verified actual scope")
            if self.actual_input is not None:
                _validate_payload(self.actual_scope, self.actual_input, self.actual_analysis)
            elif self.actual_scope == self.scope or self.actual_analysis is not None:
                raise ValueError("confirmation requires an exact actual input snapshot")
        elif any(
            item is not None
            for item in (self.actual_scope, self.actual_input, self.actual_analysis)
        ):
            raise ValueError("outcome does not support confirmed payload fields")
        return self


class ExposureReceipt(_ExposureEntry):
    sequence: _PositiveInt
    state: ExposureState
    candidate_input_id: UUID
    candidate_analysis_id: UUID | None = None
    candidate_analysis_status: AnalysisStatus | None = None
    actual_input_id: UUID | None = None
    actual_analysis_id: UUID | None = None
    actual_analysis_status: AnalysisStatus | None = None


class ExposureRecord(BaseSchema):
    receipt: ExposureReceipt
    input: InputData = Field(repr=False)
    analysis: AnalysisResult | None = Field(default=None, repr=False)


class SnapshotToken(BaseSchema):
    epoch: UUID
    scope: ScopeKey = Field(repr=False)
    version: Annotated[int, Field(ge=0)]


class Reservation(BaseSchema):
    epoch: UUID
    scope: ScopeKey = Field(repr=False)
    operation_id: UUID
    owner_id: UUID = Field(repr=False)


class EvidenceSnapshot(BaseSchema):
    token: SnapshotToken | None
    confirmed: tuple[ExposureRecord, ...] = Field(default=(), repr=False)
    delivery_unknown: tuple[ExposureReceipt, ...] = ()
    issues: tuple[CoverageIssue, ...] = ()
    coverage: CoverageStatus


class EvidenceReference(BaseSchema):
    scope: ScopeKey = Field(repr=False)
    operation_id: UUID
    input_id: UUID
    analysis_id: UUID
    statement_id: UUID


class ResolvedEvidence(BaseSchema):
    reference: EvidenceReference
    receipt: ExposureReceipt
    input: InputData = Field(repr=False)
    statement: Statement = Field(repr=False)


class EvidenceStoreLimits(BaseSchema):
    max_scopes: _PositiveInt = 128
    max_operations_per_scope: _PositiveInt = 1024
    max_inputs_per_scope: _PositiveInt = 100
    max_entities_per_scope: _PositiveInt = 1000
    max_statements_per_scope: _PositiveInt = 3000
    max_bytes_per_scope: _PositiveInt = 8 * 1024 * 1024
