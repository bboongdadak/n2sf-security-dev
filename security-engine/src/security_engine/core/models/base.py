from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict


class BaseSchema(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
        revalidate_instances="always",
        allow_inf_nan=False,
        hide_input_in_errors=True,
    )


def _require_utf8(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("text must be encodable as UTF-8") from None
    return value


def _require_nonblank(value: str) -> str:
    if not value or value != value.strip():
        raise ValueError("value must be nonblank with no surrounding whitespace")
    return value


Utf8Str = Annotated[str, AfterValidator(_require_utf8)]
NonBlankStr = Annotated[Utf8Str, AfterValidator(_require_nonblank)]
