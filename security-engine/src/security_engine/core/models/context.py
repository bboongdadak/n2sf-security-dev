import re
from datetime import UTC, datetime
from typing import Annotated, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, ValidationInfo, field_validator, model_validator

from .base import BaseSchema, NonBlankStr, Utf8Str
from .enums import InputDirection

_MAX_OFFSET = 2**63 - 1
_RECEIVED_AT_PATTERN = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


class InputContext(BaseSchema):
    request_id: UUID
    direction: InputDirection
    principal_id: NonBlankStr | None = Field(default=None, repr=False)
    organization_id: NonBlankStr | None = Field(
        default=None, repr=False, exclude_if=lambda value: value is None
    )
    session_id: NonBlankStr | None = Field(
        default=None, repr=False, exclude_if=lambda value: value is None
    )
    destination_id: NonBlankStr | None = Field(
        default=None, repr=False, exclude_if=lambda value: value is None
    )
    received_at: AwareDatetime | None = Field(
        default=None, repr=False, exclude_if=lambda value: value is None
    )

    @field_validator("received_at", mode="before")
    @classmethod
    def _parse_received_at_json(cls, value: object, info: ValidationInfo) -> object:
        if info.mode != "json" or value is None:
            return value
        if not isinstance(value, str) or _RECEIVED_AT_PATTERN.fullmatch(value) is None:
            raise ValueError("received_at must be an ISO timestamp with a timezone")
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            raise ValueError("received_at must be a valid timestamp") from None

    @field_validator("received_at")
    @classmethod
    def _normalize_received_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        try:
            return value.astimezone(UTC)
        except OverflowError:
            raise ValueError("received_at must be representable in UTC") from None


class InputData(BaseSchema):
    input_id: UUID
    context: InputContext
    text: Utf8Str = Field(repr=False)


class SourceSpan(BaseSchema):
    input_id: UUID
    start: Annotated[int, Field(ge=0, le=_MAX_OFFSET)]
    end: Annotated[int, Field(gt=0, le=_MAX_OFFSET)]

    @model_validator(mode="after")
    def _validate_order(self) -> Self:
        if self.start >= self.end:
            raise ValueError("source span start must be before end")
        return self
