"""Opt-in integration against the already installed local model and CPU Ollama adapter."""

import asyncio
import os
from uuid import uuid4

import pytest

from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import OllamaClient, OllamaSettings
from security_engine.core.models import AnalysisStatus, InputContext, InputData, InputDirection

pytestmark = pytest.mark.skipif(
    os.environ.get("N2SF_RUN_OLLAMA_INTEGRATION") != "1",
    reason="Enable N2SF_RUN_OLLAMA_INTEGRATION=1 with local Ollama and a preinstalled model",
)


def test_real_ollama_extraction():
    source = InputData(
        input_id=uuid4(),
        context=InputContext(request_id=uuid4(), direction=InputDirection.INPUT),
        text="별모래부서는 잎새정보시스템을 운영한다.",
    )

    async def run():
        settings = OllamaSettings.from_env()
        async with OllamaClient(settings) as client:
            result, trace = await InformationAnalyzer(client).analyze_with_trace(source)
        assert trace.llm_calls == 1
        assert trace.chunks[0].error is None
        metadata = trace.chunks[0].metadata
        assert metadata is not None and metadata.model == settings.model
        assert 0 < metadata.input_tokens <= 4096 - 512
        assert 0 < metadata.output_tokens <= 512
        assert trace.chunks[0].raw is None
        assert result.status is AnalysisStatus.SUCCESS, trace.rejections
        assert len(result.entities) == 2
        assert len(result.statements) == 1
        assert result.statements[0].predicate == "operates"
        assert result.statements[0].source_spans[0].start == 0

    asyncio.run(run())
