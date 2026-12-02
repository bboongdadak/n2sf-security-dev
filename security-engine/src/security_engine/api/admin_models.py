"""Versioned ingestion contracts for the local administrative audit service."""

from datetime import UTC, datetime
from typing import Annotated, Literal, Self, get_args
from uuid import UUID

from pydantic import AfterValidator, AwareDatetime, Field, model_validator

from security_engine.core.models import AnalysisResult, BaseSchema, InputDirection, ScopeKey
from security_engine.engines.aggregation.risk.models import RiskAssessmentResult

ReasonCode = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.-]{1,80}$")]
Action = Literal["ALLOW", "MASK", "BLOCK", "HOLD"]
Outcome = Literal["NOT_FORWARDED", "UPSTREAM_RESPONDED", "UPSTREAM_UNCONFIRMED"]
Grade = Literal["C", "S", "O"]
BrowserProvider = Literal["chatgpt.com", "claude.ai", "gemini.google.com"]
BROWSER_PROVIDERS = frozenset(get_args(BrowserProvider))


def _utc_datetime(value: datetime) -> datetime:
    try:
        return value.astimezone(UTC)
    except OverflowError:
        raise ValueError("timestamp must be representable in UTC") from None


UtcDatetime = Annotated[AwareDatetime, AfterValidator(_utc_datetime)]


class WebProxyEvent(BaseSchema):
    """Final network observation for a single browser decision and outbound attempt."""

    request_id: UUID
    provider: BrowserProvider
    outcome: Outcome
    upstream_status: Annotated[int, Field(ge=200, le=599)] | None = None
    observed_at: UtcDatetime

    @model_validator(mode="after")
    def validate_response_status(self) -> Self:
        if (self.outcome == "UPSTREAM_RESPONDED") != (self.upstream_status is not None):
            raise ValueError("only an observed upstream response carries its HTTP status")
        return self


class BrowserObservation(BaseSchema):
    request_id: UUID
    decision_request_id: UUID | None = None
    original_decision_request_id: UUID | None = None
    observed_at: UtcDatetime
    provider: BrowserProvider
    reason: Literal[
        "public_approved",
        "shared_code",
        "restricted_key",
        "public_unconfirmed",
        "unsupported_input",
        "mask_unconfirmed",
        "server_allowed",
        "server_masked",
        "server_blocked",
        "server_held",
        "server_unavailable",
        "notice_send_requested",
        "notice_not_allowed",
        "notice_unconfirmed",
        "draft_changed",
        "composer_interrupted",
    ]

    @model_validator(mode="after")
    def separate_observation_identity(self) -> Self:
        if self.request_id == self.decision_request_id:
            raise ValueError("observation and decision request IDs must differ")
        if self.original_decision_request_id is not None and (
            self.decision_request_id is None
            or self.original_decision_request_id in (self.request_id, self.decision_request_id)
        ):
            raise ValueError("a notice requires distinct original, decision and observation IDs")
        return self

    @property
    def action(self) -> str:
        return {
            "public_approved": "ALLOW",
            "shared_code": "MASK",
            "restricted_key": "BLOCK",
            "server_allowed": "ALLOW",
            "notice_send_requested": "ALLOW",
            "server_masked": "MASK",
            "server_blocked": "BLOCK",
        }.get(self.reason, "HOLD")


class AnalysisIngest(BaseSchema):
    scope: ScopeKey
    variant: Literal["original", "masked"]
    result: AnalysisResult = Field(repr=False)

    @model_validator(mode="after")
    def validate_context(self) -> Self:
        context = self.result.input.context
        if context.direction is not InputDirection.INPUT:
            raise ValueError("audit ingestion requires an outbound input")
        if (
            context.organization_id != self.scope.organization_id
            or context.principal_id != self.scope.principal_id
            or context.session_id != self.scope.session_id
            or context.destination_id is None
            or context.received_at is None
        ):
            raise ValueError("analysis context does not match verified scope")
        return self


class RiskAssessmentIngest(BaseSchema):
    # The engine includes this timestamp in the digest of the exact staged PendingExposure.
    pending_observed_at: UtcDatetime
    result: RiskAssessmentResult = Field(repr=False)

    @model_validator(mode="after")
    def validate_audit_times(self) -> Self:
        _utc_datetime(self.result.evaluated_at)
        _utc_datetime(self.result.expires_at)
        return self


class DecisionIngest(BaseSchema):
    decision_id: UUID
    request_id: UUID
    analysis_id: UUID
    action: Action
    reason_code: ReasonCode
    policy_version: Annotated[str, Field(min_length=1, max_length=80)]
    created_at: UtcDatetime
    original_grade: Grade | None = None
    effective_grade: Grade | None = None


class TransmissionIngest(BaseSchema):
    event_id: UUID
    attempt_id: UUID
    request_id: UUID
    decision_id: UUID | None = None
    payload_analysis_id: UUID | None = None
    payload_text_hash: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None
    outcome: Outcome
    observed_at: UtcDatetime
    upstream_status: Annotated[int, Field(ge=100, le=599)] | None = None
    actual_recipient_scope_id: Annotated[str, Field(min_length=1, max_length=256)] | None = None
    verified_delivery: bool = False

    @model_validator(mode="after")
    def validate_observation(self) -> Self:
        if self.outcome == "NOT_FORWARDED":
            if (
                any(
                    value is not None
                    for value in (
                        self.payload_analysis_id,
                        self.payload_text_hash,
                        self.upstream_status,
                        self.actual_recipient_scope_id,
                    )
                )
                or self.verified_delivery
            ):
                raise ValueError("non-forwarded events cannot claim a delivered payload")
        elif self.decision_id is None:
            raise ValueError("forwarding observations require a policy decision")
        if self.upstream_status is not None and self.outcome != "UPSTREAM_RESPONDED":
            raise ValueError("HTTP status requires an upstream response")
        if self.verified_delivery and (
            self.outcome != "UPSTREAM_RESPONDED"
            or self.payload_analysis_id is None
            or self.payload_text_hash is None
            or self.actual_recipient_scope_id is None
        ):
            raise ValueError("verified delivery requires exact payload and recipient evidence")
        return self
