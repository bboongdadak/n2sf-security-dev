"""Local GPU scheduling for the Gemini adapter; the team client validates model output."""

import asyncio
import json
from time import monotonic

import httpx

from security_engine.core.llm import LLMRequestError, OllamaSettings

KEEP_ALIVE = "15m"
_KEEP_ALIVE_SECONDS = 900
_REFRESH_SECONDS = 600
_RETRY_SECONDS = 10
_REQUEST_LIMIT = 128 * 1024
_EXPECTED_VERSION = "0.40.19"


class GeminiGpuTransport(httpx.AsyncBaseTransport):
    """Forward the team's chat request with local hardware and residency options."""

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport or httpx.AsyncHTTPTransport(
            trust_env=False,
            retries=0,
            limits=httpx.Limits(max_connections=1, max_keepalive_connections=1),
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "http" or request.url.host not in {"127.0.0.1", "::1"}:
            raise LLMRequestError()
        if request.method == "POST" and request.url.path == "/api/chat":
            payload = json.loads(request.content)
            payload["options"]["num_gpu"] = 99
            payload["keep_alive"] = KEEP_ALIVE
            body = json.dumps(
                payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")
            ).encode()
            if len(body) > _REQUEST_LIMIT:
                raise LLMRequestError()
            headers = request.headers.copy()
            headers["content-length"] = str(len(body))
            request = httpx.Request(
                request.method,
                request.url,
                headers=headers,
                content=body,
                extensions=request.extensions,
            )
        return await self._transport.handle_async_request(request)

    async def aclose(self) -> None:
        await self._transport.aclose()


class _PreloadFailure(Exception):
    def __init__(self, code: str):
        self.code = code


class GeminiModelWarmup:
    """Load the installed model without a prompt and refresh its local residency."""

    def __init__(
        self, settings: OllamaSettings, *, transport: httpx.AsyncBaseTransport | None = None
    ):
        self._settings = OllamaSettings.model_validate(settings)
        self._client = httpx.AsyncClient(
            base_url=self._settings.base_url,
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            headers={"accept-encoding": "identity"},
            timeout=httpx.Timeout(90.0, connect=3.0),
        )
        self._expires = 0.0
        self._task: asyncio.Task | None = None
        self.error_code: str | None = None

    @property
    def ready(self) -> bool:
        return monotonic() < self._expires

    async def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._maintain())

    async def close(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        self._expires = 0.0
        await self._client.aclose()

    async def _request_json(self, method: str, path: str, payload: dict | None = None) -> dict:
        async with self._client.stream(method, path, json=payload) as response:
            if path == "/api/chat" and response.status_code == 404:
                raise _PreloadFailure("model_not_installed")
            if (
                response.status_code != 200
                or response.headers.get("content-encoding", "identity") != "identity"
            ):
                raise _PreloadFailure("model_unavailable")
            data = bytearray()
            async for chunk in response.aiter_bytes():
                if len(chunk) + len(data) > 8192:
                    raise _PreloadFailure("analysis_failed")
                data.extend(chunk)
        result = json.loads(data)
        if not isinstance(result, dict):
            raise _PreloadFailure("analysis_failed")
        return result

    async def _load(self) -> None:
        version = await self._request_json("GET", "/api/version")
        if version.get("version") != _EXPECTED_VERSION:
            raise _PreloadFailure("model_version_mismatch")
        model = f"{self._settings.model}:local"
        result = await self._request_json(
            "POST",
            "/api/chat",
            {
                "model": model,
                "messages": [],
                "stream": False,
                "keep_alive": KEEP_ALIVE,
                "options": {"num_gpu": 99, "num_ctx": 4096},
            },
        )
        if (
            result.get("model") != model
            or result.get("done") is not True
            or result.get("done_reason") != "load"
            or "error" in result
            or any(result.get(field) not in ("", None) for field in ("remote_model", "remote_host"))
        ):
            raise _PreloadFailure("analysis_failed")

    async def _maintain(self) -> None:
        while True:
            try:
                async with asyncio.timeout(90):
                    await self._load()
                self._expires = monotonic() + _KEEP_ALIVE_SECONDS
                self.error_code = None
            except _PreloadFailure as exc:
                self.error_code = exc.code
                if exc.code in {"model_not_installed", "model_version_mismatch"}:
                    self._expires = 0.0
            except (httpx.HTTPError, TimeoutError):
                self.error_code = "model_unavailable"
            except (ValueError, RecursionError):
                self.error_code = "analysis_failed"
            await asyncio.sleep(_RETRY_SECONDS if self.error_code else _REFRESH_SECONDS)
