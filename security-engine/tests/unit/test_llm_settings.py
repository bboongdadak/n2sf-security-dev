import asyncio

import httpx
import pytest
from pydantic import BaseModel, ValidationError

from security_engine.core.llm import (
    LLMConfigurationError,
    LLMMessage,
    LLMRequest,
    LLMRequestError,
    OllamaClient,
    OllamaSettings,
)


def test_loads_process_environment_without_dotenv(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("LLM_MODEL=ignored\n", encoding="utf-8")
    for name in (
        "LLM_PROVIDER",
        "LLM_BASE_URL",
        "LLM_MODEL",
        "LLM_TIMEOUT_SECONDS",
        "LLM_CONNECT_TIMEOUT_SECONDS",
        "LLM_READ_TIMEOUT_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)
    defaults = OllamaSettings.from_env()
    assert defaults.provider == "ollama"
    assert defaults.base_url == "http://127.0.0.1:11434"
    assert defaults.model == "qwen3:4b-instruct-2507-q4_K_M"
    assert defaults.timeout_seconds == 120.0

    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:11500/")
    monkeypatch.setenv("LLM_MODEL", "qwen3:1.7b-q4_K_M")
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "150")
    monkeypatch.setenv("LLM_CONNECT_TIMEOUT_SECONDS", "2.5")
    monkeypatch.setenv("LLM_READ_TIMEOUT_SECONDS", "110")
    configured = OllamaSettings.from_env()
    assert configured.base_url == "http://127.0.0.1:11500"
    assert configured.model == "qwen3:1.7b-q4_K_M"
    assert configured.timeout_seconds == 150.0
    assert configured.connect_timeout_seconds == 2.5
    assert configured.read_timeout_seconds == 110.0


def test_default_http_transport_and_client_disable_environment_configuration(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:8080")
    monkeypatch.setenv("ALL_PROXY", "http://proxy.invalid:8080")
    monkeypatch.setenv("NO_PROXY", "")
    make_transport = httpx.AsyncHTTPTransport
    make_client = httpx.AsyncClient
    options = {}

    def real_transport(**kwargs):
        options["transport_trust_env"] = kwargs.get("trust_env")
        return make_transport(**kwargs)

    def real_client(**kwargs):
        client = make_client(**kwargs)
        options["client_trust_env"] = client.trust_env
        options["client_follow_redirects"] = client.follow_redirects
        return client

    monkeypatch.setattr(httpx, "AsyncHTTPTransport", real_transport)
    monkeypatch.setattr(httpx, "AsyncClient", real_client)

    async def run() -> None:
        async with OllamaClient(OllamaSettings()):
            assert options == {
                "transport_trust_env": False,
                "client_trust_env": False,
                "client_follow_redirects": False,
            }

    asyncio.run(run())


@pytest.mark.parametrize(
    "url",
    [
        "http://external.invalid:11434",
        "http://localhost:11434",
        "http://127.0.0.1.external.invalid:11434",
        "http://127.0.0.1@external.invalid:11434",
        "http://TEST-ONLY-USER:TEST-ONLY-PASSWORD@127.0.0.1:11434",
        "http://127.0.0.1:11434/api/other",
        "http://127.0.0.1:11434/?query=1",
        "http://127.0.0.1:11434/#fragment",
        "http://127.0.0.1:11434//",
        "http://127.0.0.1:0",
        "http://127.0.0.1:65536",
        "http://127.0.0.1:11434\n",
        "http://2130706433:11434",
        "http://[::ffff:127.0.0.1]:11434",
        "http://[::2]:11434",
        "https://127.0.0.1:11434",
    ],
)
def test_endpoint_restrictions_reject_unsafe_origins_before_transport(url, monkeypatch):
    monkeypatch.setenv("LLM_BASE_URL", url)
    transport = httpx.MockTransport(lambda _request: pytest.fail("Unexpected HTTP request"))
    with pytest.raises(LLMConfigurationError) as raised:
        OllamaClient(transport=transport)
    assert url not in str(raised.value)
    assert raised.value.__context__ is None


@pytest.mark.parametrize(
    "model",
    [
        "qwen3:cloud",
        "qwen3:4b:local",
        "qwen3:4b:CLOUD",
        "qwen3:4b-CLOUD",
        "qwen3-cloud",
        "https://external.invalid/model",
        "qwen3:4b?token=TEST-ONLY-VALUE",
        "qwen3:4b ",
    ],
)
def test_model_configuration_rejects_cloud_and_unsafe_names(model, monkeypatch):
    monkeypatch.setenv("LLM_MODEL", model)
    with pytest.raises(LLMConfigurationError) as raised:
        OllamaSettings.from_env()
    assert model not in str(raised.value)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("LLM_PROVIDER", "external"),
        ("LLM_TIMEOUT_SECONDS", "0"),
        ("LLM_TIMEOUT_SECONDS", "inf"),
        ("LLM_CONNECT_TIMEOUT_SECONDS", "NaN"),
        ("LLM_READ_TIMEOUT_SECONDS", "-1"),
        ("LLM_READ_TIMEOUT_SECONDS", "TEST-ONLY-VALUE"),
    ],
)
def test_rejects_invalid_provider_and_timeout_settings(name, value, monkeypatch):
    monkeypatch.setenv(name, value)
    with pytest.raises(LLMConfigurationError) as raised:
        OllamaSettings.from_env()
    assert raised.value.__context__ is None
    assert "TEST-ONLY-VALUE" not in str(raised.value)


def test_revalidates_settings_created_without_pydantic_validation():
    unsafe = OllamaSettings.model_construct(base_url="http://external.invalid:11434")
    transport = httpx.MockTransport(lambda _request: pytest.fail("Unexpected HTTP request"))
    with pytest.raises(LLMConfigurationError):
        OllamaClient(unsafe, transport=transport)


def test_text_only_request_contract():
    with pytest.raises(ValidationError):
        LLMRequest.model_validate({"messages": ()})
    with pytest.raises(ValidationError):
        LLMMessage.model_validate({"role": "user", "content": "hello", "tool_calls": []})
    with pytest.raises(ValidationError):
        LLMMessage.model_validate({"role": "tool", "content": "hello"})
    with pytest.raises(ValidationError):
        LLMMessage.model_validate({"role": "user", "content": "hello\ud800"})


def test_revalidates_requests_before_transmission():
    class Output(BaseModel):
        answer: str

    request = LLMRequest.model_construct(
        messages=(LLMMessage.model_construct(role="tool", content="TEST-ONLY-VALUE"),)
    )

    async def run() -> None:
        transport = httpx.MockTransport(lambda _request: pytest.fail("Unexpected HTTP request"))
        async with OllamaClient(OllamaSettings(), transport=transport) as client:
            with pytest.raises(LLMRequestError) as raised:
                await client.generate(request, Output)
        assert raised.value.__context__ is None
        assert "TEST-ONLY-VALUE" not in str(raised.value)

    asyncio.run(run())
