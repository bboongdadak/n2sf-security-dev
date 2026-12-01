import asyncio
import os
from typing import Literal

import pytest
from pydantic import BaseModel, ConfigDict

from security_engine.core.llm import LLMMessage, LLMRequest, OllamaClient, OllamaSettings

pytestmark = pytest.mark.skipif(
    os.environ.get("N2SF_RUN_OLLAMA_INTEGRATION") != "1",
    reason="Enable N2SF_RUN_OLLAMA_INTEGRATION=1 with local Ollama and a preinstalled model",
)


class SyntheticResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    answer: Literal["ok"]


class SyntheticOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    result: SyntheticResult


def test_local_ollama_structured_output():
    settings = OllamaSettings.from_env()
    request = LLMRequest(
        messages=(
            LLMMessage(role="system", content='Return the JSON object {"result":{"answer":"ok"}}.'),
            LLMMessage(role="user", content="This is a synthetic connectivity check."),
        )
    )

    async def run() -> None:
        async with OllamaClient(settings) as client:
            response = await client.generate(request, SyntheticOutput)
        assert response.output.result.answer == "ok"
        assert response.metadata.model == settings.model
        assert 0 < response.metadata.elapsed_seconds <= settings.timeout_seconds
        assert response.metadata.input_tokens is not None and response.metadata.input_tokens > 0
        assert response.metadata.output_tokens is not None and response.metadata.output_tokens > 0

    asyncio.run(run())
