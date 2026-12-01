import asyncio
import importlib
import json
from pathlib import Path

import httpx
import pytest

from security_engine.core.llm import LLMRequestError, OllamaSettings


@pytest.fixture
def runtime(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    return importlib.import_module("gemini_ollama_runtime")


def test_hardware_transport_preserves_team_request_and_response(runtime):
    observed = []

    async def serve(request):
        observed.append(request)
        return httpx.Response(200, json={"from": "upstream"})

    async def run():
        adapter = runtime.GeminiGpuTransport(transport=httpx.MockTransport(serve))
        original = {
            "model": "qwen3:test:local",
            "think": False,
            "truncate": False,
            "messages": [{"role": "user", "content": "가상 입력"}],
            "format": {"type": "object"},
            "options": {
                "num_gpu": 0,
                "num_predict": 512,
                "num_ctx": 4096,
                "temperature": 0,
            },
        }
        async with httpx.AsyncClient(
            transport=adapter, base_url="http://127.0.0.1:11434"
        ) as client:
            assert (await client.get("/api/version")).json() == {"from": "upstream"}
            response = await client.post(
                "/api/chat", json=original, headers={"x-test": "preserved"}
            )
            assert response.json() == {"from": "upstream"}
            with pytest.raises(LLMRequestError):
                await client.post("https://untrusted.invalid/api/chat", json=original)
            with pytest.raises(LLMRequestError):
                await client.post("/api/chat", json={**original, "padding": "p" * (128 * 1024)})
        assert len(observed) == 2
        assert observed[0].method == "GET" and not observed[0].content
        actual = json.loads(observed[1].content)
        assert actual == {
            **original,
            "options": {**original["options"], "num_gpu": 99},
            "keep_alive": "15m",
        }
        assert int(observed[1].headers["content-length"]) == len(observed[1].content)
        assert observed[1].headers["x-test"] == "preserved"
        assert "timeout" in observed[1].extensions

    asyncio.run(run())


def test_transient_refresh_failure_preserves_previous_residency(runtime, monkeypatch):
    async def run():
        checked = asyncio.Event()
        version_checks = 0
        monkeypatch.setattr(runtime, "_REFRESH_SECONDS", 0)

        async def respond(request):
            nonlocal version_checks
            if request.url.path == "/api/version":
                version_checks += 1
                if version_checks == 2:
                    checked.set()
                    raise httpx.ConnectError("test")
                return httpx.Response(200, json={"version": "0.40.19"})
            return httpx.Response(
                200,
                json={
                    "model": "qwen3:test:local",
                    "done": True,
                    "done_reason": "load",
                },
            )

        warmup = runtime.GeminiModelWarmup(
            OllamaSettings(model="qwen3:test"), transport=httpx.MockTransport(respond)
        )
        try:
            await warmup.start()
            await asyncio.wait_for(checked.wait(), timeout=1)
            assert warmup.ready and warmup.error_code == "model_unavailable"
        finally:
            await warmup.close()
        assert not warmup.ready

    asyncio.run(run())


@pytest.mark.parametrize(
    ("failure", "code"),
    [
        ("ok", None),
        ("wrong_version", "model_version_mismatch"),
        ("absent", "model_not_installed"),
        ("remote", "analysis_failed"),
        ("redirect", "model_unavailable"),
        ("not_loaded", "analysis_failed"),
    ],
)
def test_preload_checks_local_model_and_sends_no_user_content(runtime, failure, code):
    calls = []

    async def respond(request):
        calls.append(request)
        if request.url.path == "/api/version":
            return httpx.Response(
                200, json={"version": "other" if failure == "wrong_version" else "0.40.19"}
            )
        if failure == "absent":
            return httpx.Response(404)
        if failure == "redirect":
            return httpx.Response(307, headers={"location": "http://elsewhere.invalid"})
        return httpx.Response(
            200,
            json={
                "done": True,
                "done_reason": "stop" if failure == "not_loaded" else "load",
                "model": "qwen3:test:local",
                "remote_host": "cloud" if failure == "remote" else None,
            },
        )

    async def run():
        warmup = runtime.GeminiModelWarmup(
            OllamaSettings(model="qwen3:test"), transport=httpx.MockTransport(respond)
        )
        try:
            await warmup.start()
            await warmup.start()
            for _ in range(8):
                await asyncio.sleep(0)
                if warmup.ready or warmup.error_code:
                    break
            assert warmup.ready == (failure == "ok")
            assert warmup.error_code == code
            assert [x.url.path for x in calls] == (
                ["/api/version"] if failure == "wrong_version" else ["/api/version", "/api/chat"]
            )
            if len(calls) > 1:
                assert json.loads(calls[1].content) == {
                    "model": "qwen3:test:local",
                    "messages": [],
                    "stream": False,
                    "keep_alive": "15m",
                    "options": {"num_gpu": 99, "num_ctx": 4096},
                }
        finally:
            await warmup.close()

    asyncio.run(run())
