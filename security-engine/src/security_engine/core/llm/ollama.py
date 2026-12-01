"""Local Ollama adapter for structured generation."""

import asyncio
import json
import math
import os
import re
from time import perf_counter
from types import TracebackType
from typing import Annotated, Literal, Self

import httpx
from pydantic import BaseModel, Field, ValidationError, field_validator

from security_engine.core.models.base import BaseSchema

from .errors import (
    LLMConfigurationError,
    LLMConnectionError,
    LLMError,
    LLMGenerationInterruptedError,
    LLMHTTPError,
    LLMRequestError,
    LLMResponseError,
    LLMServerVersionError,
    LLMTimeoutError,
    LLMTransportError,
)
from .models import LLMMetadata, LLMRequest, LLMResponse

_OLLAMA_VERSION = "0.40.19"
_MAX_REQUEST_BYTES = 128 * 1024
_MAX_RESPONSE_BYTES = 1024 * 1024
_LOCAL_URL = re.compile(r"http://(?:127\.0\.0\.1|\[::1\])(?::([0-9]{1,5}))?/?")
_MODEL_PART = r"[A-Za-z0-9_][A-Za-z0-9_.-]*"
_MODEL_NAME = re.compile(rf"(?:{_MODEL_PART}/)?{_MODEL_PART}(?::{_MODEL_PART})?")
_TimeoutSeconds = Annotated[float, Field(gt=0, allow_inf_nan=False)]


class OllamaSettings(BaseSchema):
    """Ollama settings with explicit process environment loading."""

    provider: Literal["ollama"] = "ollama"
    base_url: str = Field(default="http://127.0.0.1:11434", repr=False)
    model: str = "qwen3:4b-instruct-2507-q4_K_M"
    timeout_seconds: _TimeoutSeconds = 120.0
    connect_timeout_seconds: _TimeoutSeconds = 3.0
    read_timeout_seconds: _TimeoutSeconds = 100.0

    @field_validator("base_url")
    @classmethod
    def _validate_local_url(cls, value: str) -> str:
        match = _LOCAL_URL.fullmatch(value)
        if not match or (match[1] is not None and not 1 <= int(match[1]) <= 65535):
            raise ValueError("a literal HTTP loopback origin is required")
        return value.rstrip("/")

    @field_validator("model")
    @classmethod
    def _validate_model(cls, value: str) -> str:
        if not _MODEL_NAME.fullmatch(value) or value.lower().endswith(
            (":local", ":cloud", "-cloud")
        ):
            raise ValueError("a model name without a source selector is required")
        return value

    @classmethod
    def from_env(cls) -> Self:
        values: dict[str, str | float] = {}
        try:
            for field in cls.model_fields:
                value = os.environ.get(f"LLM_{field.upper()}")
                if value is not None:
                    values[field] = float(value) if field.endswith("_seconds") else value
            return cls.model_validate(values)
        except ValueError:
            pass
        raise LLMConfigurationError()


class _OllamaTransport(httpx.AsyncBaseTransport):
    def __init__(self, transport: httpx.AsyncBaseTransport) -> None:
        self._transport = transport

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await self._transport.handle_async_request(request)
        # HTTPX logs these values before response hooks can sanitize them.
        response.extensions.pop("reason_phrase", None)
        response.extensions.pop("http_version", None)
        if 300 <= response.status_code < 400:
            # HTTPX can parse Location even with redirect following disabled.
            response.headers.pop("location", None)
        response.headers.pop("set-cookie", None)
        return response

    async def aclose(self) -> None:
        await self._transport.aclose()


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _reject_json_constant(_value: str) -> None:
    raise ValueError("invalid JSON constant")


def _finite_json_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON number")
    return number


def _parse_json(
    value: str, stage: Literal["envelope", "json"], metadata: LLMMetadata | None = None
) -> object:
    try:
        return json.loads(
            value,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_finite_json_float,
        )
    except (ValueError, RecursionError):
        pass
    raise LLMResponseError(stage, metadata=metadata)


def _decode_envelope(body: bytes) -> dict[str, object]:
    try:
        value = body.decode("utf-8")
    except UnicodeDecodeError:
        pass
    else:
        envelope = _parse_json(value, "envelope")
        if isinstance(envelope, dict):
            return envelope
    raise LLMResponseError("envelope")


def _encode_chat_request(model: str, request: LLMRequest, response_model: type[BaseModel]) -> bytes:
    try:
        if not issubclass(response_model, BaseModel):
            raise TypeError("a Pydantic response model is required")
        request = LLMRequest.model_validate(request)
        payload = {
            "model": model,
            "messages": [
                {"role": message.role, "content": message.content} for message in request.messages
            ],
            "format": response_model.model_json_schema(),
            "stream": False,
            "think": False,
            "truncate": False,
            "shift": False,
            "options": {"num_gpu": 0, "num_ctx": 4096, "num_predict": 512, "temperature": 0},
        }
        body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except Exception:
        # Caller-provided schema generation can raise arbitrary exceptions.
        pass
    else:
        if len(body) <= _MAX_REQUEST_BYTES:
            return body
    raise LLMRequestError()


def _get_content(envelope: dict[str, object], expected_model: str) -> tuple[str, bool]:
    if "error" in envelope:
        raise LLMResponseError("envelope")
    done = envelope.get("done")
    reason = envelope.get("done_reason", "")  # Ollama can omit an empty termination reason.
    if done is False:
        raise LLMGenerationInterruptedError()
    if done is not True or not isinstance(reason, str):
        raise LLMResponseError("envelope")
    if envelope.get("model") != expected_model or any(
        envelope.get(name) not in (None, "") for name in ("remote_model", "remote_host")
    ):
        raise LLMResponseError("envelope")
    message = envelope.get("message")
    if (
        not isinstance(message, dict)
        or message.get("role") != "assistant"
        or message.get("tool_calls", []) != []
        or not isinstance(content := message.get("content"), str)
    ):
        raise LLMResponseError("envelope")
    return content, reason == "stop"


def _get_metadata(envelope: dict[str, object], model: str, elapsed: float) -> LLMMetadata:
    try:
        return LLMMetadata.model_validate(
            {
                "model": model,
                "elapsed_seconds": elapsed,
                "total_duration_ns": envelope.get("total_duration"),
                "load_duration_ns": envelope.get("load_duration"),
                "prompt_eval_duration_ns": envelope.get("prompt_eval_duration"),
                "eval_duration_ns": envelope.get("eval_duration"),
                "input_tokens": envelope.get("prompt_eval_count"),
                "cached_input_tokens": envelope.get("prompt_eval_cached_count"),
                "output_tokens": envelope.get("eval_count"),
            }
        )
    except ValidationError:
        pass
    raise LLMResponseError("envelope")


def _validate_output[OutputT: BaseModel](
    content: str, response_model: type[OutputT], metadata: LLMMetadata
) -> OutputT:
    # Check duplicate keys before retaining Pydantic's JSON-mode type semantics.
    _parse_json(content, "json", metadata)
    try:
        return response_model.model_validate_json(content, strict=True, extra="forbid")
    except Exception:
        # Validators supplied by callers may include model output in their errors.
        pass
    raise LLMResponseError("schema", metadata=metadata)


def _assemble_response[OutputT: BaseModel](
    output: OutputT, response_model: type[OutputT], metadata: LLMMetadata
) -> LLMResponse[OutputT]:
    try:
        # Both values have been validated. Assembly must not rerun output validators.
        return LLMResponse[response_model].model_construct(output=output, metadata=metadata)
    except Exception:
        pass
    raise LLMResponseError("schema", metadata=metadata)


async def _read_body(response: httpx.Response) -> bytes:
    if response.headers.get("content-encoding", "identity").lower() != "identity":
        raise LLMResponseError("envelope")
    if response.is_stream_consumed:
        if len(response.content) > _MAX_RESPONSE_BYTES:
            raise LLMResponseError("envelope")
        return response.content
    body = bytearray()
    async for chunk in response.aiter_raw():
        if len(body) + len(chunk) > _MAX_RESPONSE_BYTES:
            raise LLMResponseError("envelope")
        body.extend(chunk)
    return bytes(body)


class OllamaClient:
    """Reuse one connection pool and serialize requests through this client."""

    def __init__(
        self,
        settings: OllamaSettings | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = self._validated_settings(settings)
        self._lock = asyncio.Lock()
        if transport is None:
            transport = httpx.AsyncHTTPTransport(
                trust_env=False,
                retries=0,
                limits=httpx.Limits(max_connections=1, max_keepalive_connections=1),
            )
        self._http = httpx.AsyncClient(
            base_url=self._settings.base_url,
            transport=_OllamaTransport(transport),
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(
                self._settings.read_timeout_seconds,
                connect=self._settings.connect_timeout_seconds,
            ),
            headers={"accept-encoding": "identity"},
        )

    @staticmethod
    def _validated_settings(settings: OllamaSettings | None) -> OllamaSettings:
        if settings is None:
            return OllamaSettings.from_env()
        try:
            return OllamaSettings.model_validate(settings)
        except ValidationError:
            pass
        raise LLMConfigurationError()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        try:
            async with self._lock:
                await self._http.aclose()
                return
        except Exception:
            pass
        raise LLMTransportError()

    async def _exchange(self, method: str, path: str, content: bytes | None = None) -> bytes:
        headers = {"content-type": "application/json"} if content is not None else None
        try:
            async with self._http.stream(
                method, path, content=content, headers=headers
            ) as response:
                if not 200 <= response.status_code < 300:
                    raise LLMHTTPError(response.status_code)
                return await _read_body(response)
        except httpx.ConnectTimeout:
            error = LLMTimeoutError("connect")
        except httpx.ReadTimeout:
            error = LLMTimeoutError("read")
        except httpx.WriteTimeout:
            error = LLMTimeoutError("write")
        except httpx.PoolTimeout:
            error = LLMTimeoutError("pool")
        except httpx.ConnectError:
            error = LLMConnectionError()
        except httpx.HTTPError:
            error = LLMTransportError()
        raise error

    async def generate[OutputT: BaseModel](
        self, request: LLMRequest, response_model: type[OutputT]
    ) -> LLMResponse[OutputT]:
        loop = asyncio.get_running_loop()
        started = perf_counter()
        deadline = loop.time() + self._settings.timeout_seconds
        model = self._settings.model
        local_model = f"{model}:local"
        try:
            async with asyncio.timeout_at(deadline), self._lock:
                if self._http.is_closed:
                    raise LLMRequestError()
                payload = _encode_chat_request(local_model, request, response_model)
                if loop.time() >= deadline:
                    raise LLMTimeoutError("total")
                version = _decode_envelope(await self._exchange("GET", "/api/version"))
                if "error" in version or version.get("version") != _OLLAMA_VERSION:
                    raise LLMServerVersionError()
                if loop.time() >= deadline:
                    raise LLMTimeoutError("total")
                envelope = _decode_envelope(await self._exchange("POST", "/api/chat", payload))
                content, completed = _get_content(envelope, local_model)
                metadata = _get_metadata(envelope, model, perf_counter() - started)
                if not completed:
                    raise LLMGenerationInterruptedError(metadata=metadata)
                output = _validate_output(content, response_model, metadata)
                result = _assemble_response(output, response_model, metadata)
                if loop.time() >= deadline:
                    raise LLMTimeoutError("total")
                return result
        except LLMError:
            if loop.time() < deadline:
                raise
        except TimeoutError:
            pass
        raise LLMTimeoutError("total")
