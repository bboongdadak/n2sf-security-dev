"""Versioned ingestion contracts for the local administrative audit service."""

from datetime import UTC, datetime
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AfterValidator, AwareDatetime, Field, model_validator

from security_engine.core.models import AnalysisResult, BaseSchema, InputDirection, ScopeKey

ReasonCode = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.-]{1,80}$")]
Action = Literal["ALLOW", "MASK", "BLOCK", "HOLD"]
Outcome = Literal["NOT_FORWARDED", "UPSTREAM_RESPONDED", "UPSTREAM_UNCONFIRMED"]
Grade = Literal["C", "S", "O"]


def _utc_datetime(value: datetime) -> datetime:
    try:
        return value.astimezone(UTC)
    except OverflowError:
        raise ValueError("timestamp must be representable in UTC") from None


UtcDatetime = Annotated[AwareDatetime, AfterValidator(_utc_datetime)]


class BrowserObservation(BaseSchema):
    request_id: UUID
    observed_at: UtcDatetime
    provider: Literal["chatgpt.com", "claude.ai", "gemini.google.com"]
    reason: Literal[
        "public_approved",
        "shared_code",
        "restricted_key",
        "public_unconfirmed",
        "unsupported_input",
        "mask_unconfirmed",
    ]

    @property
    def action(self) -> str:
        return {
            "public_approved": "ALLOW",
            "shared_code": "MASK",
            "restricted_key": "BLOCK",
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
