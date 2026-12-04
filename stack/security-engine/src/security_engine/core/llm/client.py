"""Interface for internal structured generation."""

from typing import Protocol

from pydantic import BaseModel

from .models import LLMRequest, LLMResponse


class LLMClient(Protocol):
    async def generate[OutputT: BaseModel](
        self, request: LLMRequest, response_model: type[OutputT]
    ) -> LLMResponse[OutputT]: ...

    async def aclose(self) -> None: ...
