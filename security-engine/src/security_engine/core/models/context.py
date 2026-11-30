from typing import Annotated, Self
from uuid import UUID

from pydantic import Field, model_validator

from .base import BaseSchema, NonBlankStr, Utf8Str
from .enums import InputDirection

_MAX_OFFSET = 2**63 - 1


class InputContext(BaseSchema):
    request_id: UUID
    direction: InputDirection
    principal_id: NonBlankStr | None = Field(default=None, repr=False)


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
