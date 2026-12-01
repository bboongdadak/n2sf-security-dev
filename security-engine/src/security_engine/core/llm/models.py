"""Provider-neutral types for text requests and structurally checked generation."""

from typing import Annotated, Literal

from pydantic import BaseModel, Field

from security_engine.core.models.base import BaseSchema, NonBlankStr, Utf8Str

NonnegativeInt = Annotated[int, Field(ge=0)]


class LLMMessage(BaseSchema):
    role: Literal["system", "user", "assistant"]
    content: Utf8Str = Field(repr=False)


class LLMRequest(BaseSchema):
    messages: Annotated[tuple[LLMMessage, ...], Field(min_length=1, repr=False)]


class LLMMetadata(BaseSchema):
    model: NonBlankStr
    elapsed_seconds: Annotated[float, Field(ge=0)]
    total_duration_ns: NonnegativeInt | None = None
    load_duration_ns: NonnegativeInt | None = None
    prompt_eval_duration_ns: NonnegativeInt | None = None
    eval_duration_ns: NonnegativeInt | None = None
    input_tokens: NonnegativeInt | None = None
    cached_input_tokens: NonnegativeInt | None = None
    output_tokens: NonnegativeInt | None = None


class LLMResponse[OutputT: BaseModel](BaseSchema):
    """Schema-validated model output whose claims still require independent verification."""

    output: OutputT = Field(repr=False)
    metadata: LLMMetadata
