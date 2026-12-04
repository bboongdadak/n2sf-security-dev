"""Case-local observations of the existing Ollama client's generation calls."""

import asyncio
from collections import deque
from hashlib import sha256
from time import monotonic
from types import TracebackType
from typing import Literal, Self

import httpx
from pydantic import BaseModel, ValidationError

from security_engine.core.llm import (
    LLMConfigurationError,
    LLMConnectionError,
    LLMError,
    LLMGenerationInterruptedError,
    LLMHTTPError,
    LLMMetadata,
    LLMRequest,
    LLMRequestError,
    LLMResponse,
    LLMResponseError,
    LLMServerVersionError,
    LLMTimeoutError,
    LLMTransportError,
    OllamaClient,
    OllamaSettings,
)
from security_engine.core.models.base import BaseSchema

Stage = Literal["extraction", "semantic"]
_MAX_HASH_BYTES = 128 * 1024
_MAX_RECORDS = 1024


class OllamaResponseMetrics(BaseSchema):
    input_tokens: int | None = None
    cached_input_tokens: int | None = None
    output_tokens: int | None = None
    total_duration_ns: int | None = None
    load_duration_ns: int | None = None
    prompt_eval_duration_ns: int | None = None
    eval_duration_ns: int | None = None


class OllamaObservation(BaseSchema):
    case_ref: int
    turn_ref: int
    stage: Stage
    generate_attempt: int
    chat_post_attempts: int
    request_sha256: str | None
    elapsed_seconds: float
    technical_code: str | None
    response_metrics: OllamaResponseMetrics


class _ObservingTransport(httpx.AsyncBaseTransport):
    def __init__(self, upstream: httpx.AsyncBaseTransport) -> None:
        self._upstream = upstream
        self.chat_post_attempts = 0
        self.request_sha256: str | None = None

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        is_chat = False
        try:
            is_chat = request.method == "POST" and request.url.path == "/api/chat"
            if is_chat:
                self.request_sha256 = None
                body = request.content
                if len(body) <= _MAX_HASH_BYTES:
                    self.request_sha256 = sha256(body).hexdigest()
        except Exception:
            # Unavailable request bytes or hashing failures must leave dispatch intact.
            pass
        delegate = self._upstream.handle_async_request
        if is_chat:
            self.chat_post_attempts += 1
        return await delegate(request)

    async def aclose(self) -> None:
        await self._upstream.aclose()


_ERROR_CODES = (
    (LLMServerVersionError, "server_version"),
    (LLMConfigurationError, "configuration"),
    (LLMRequestError, "request"),
    (LLMConnectionError, "connection"),
    (LLMTransportError, "transport"),
    (LLMHTTPError, "http"),
    (LLMGenerationInterruptedError, "generation_interrupted"),
    (LLMError, "llm_error"),
)


def _technical_code(error: BaseException | None) -> str | None:
    if error is None:
        return None
    if isinstance(error, asyncio.CancelledError):
        return "cancelled"
    if isinstance(error, LLMResponseError):
        stage = getattr(error, "stage", None)
        if type(stage) is str and stage in ("envelope", "json", "schema"):
            return f"response_{stage}"
        return "response"
    if isinstance(error, LLMTimeoutError):
        stage = getattr(error, "stage", None)
        if type(stage) is str and stage in ("connect", "read", "write", "pool", "total"):
            return f"timeout_{stage}"
        return "timeout"
    for error_type, code in _ERROR_CODES:
        if isinstance(error, error_type):
            return code
    return "unexpected_error"


def _response_metrics(metadata: LLMMetadata | None) -> OllamaResponseMetrics:
    if isinstance(metadata, LLMMetadata):
        try:
            return OllamaResponseMetrics.model_validate(metadata, from_attributes=True)
        except ValidationError:
            pass
    return OllamaResponseMetrics()


class OllamaObserver:
    """Own one client, one sequential case, and a bounded log of recent invocations."""

    def __init__(
        self,
        settings: OllamaSettings,
        *,
        case_ref: int,
        transport: httpx.AsyncBaseTransport | None = None,
        record_limit: int = 256,
    ) -> None:
        if not isinstance(settings, OllamaSettings):
            raise TypeError("explicit OllamaSettings are required")
        if type(case_ref) is not int or not 0 <= case_ref <= 2**31 - 1:
            raise ValueError("case_ref must be a nonnegative 32-bit signed integer")
        if type(record_limit) is not int or not 1 <= record_limit <= _MAX_RECORDS:
            raise ValueError("record_limit must be between 1 and 1024")
        try:
            validated_settings = OllamaSettings.model_validate(settings)
        except ValidationError:
            validated_settings = None
        if validated_settings is None:
            raise LLMConfigurationError()
        if transport is None:
            # Match OllamaClient's default upstream when injecting the observation layer.
            transport = httpx.AsyncHTTPTransport(
                trust_env=False,
                retries=0,
                limits=httpx.Limits(max_connections=1, max_keepalive_connections=1),
            )
        self._transport = _ObservingTransport(transport)
        self._client = OllamaClient(validated_settings, transport=self._transport)
        self._case_ref = case_ref
        self._scope: tuple[int, Stage] | None = None
        self._active = False
        self._generate_attempts = 0
        self._records: deque[OllamaObservation] = deque(maxlen=record_limit)

    def set_scope(self, *, turn_ref: int, stage: Stage) -> None:
        if self._active:
            raise RuntimeError("cannot change observation scope during generation")
        if type(turn_ref) is not int or not 0 <= turn_ref <= 2**31 - 1:
            raise ValueError("turn_ref must be a nonnegative 32-bit signed integer")
        if type(stage) is not str or stage not in ("extraction", "semantic"):
            raise ValueError("invalid observation stage")
        self._scope = (turn_ref, stage)

    @property
    def generate_attempts(self) -> int:
        return self._generate_attempts

    @property
    def chat_post_attempts(self) -> int:
        return self._transport.chat_post_attempts

    @property
    def dropped_records(self) -> int:
        completed = self._generate_attempts - int(self._active)
        return completed - len(self._records)

    @property
    def records(self) -> tuple[OllamaObservation, ...]:
        return tuple(self._records)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        try:
            await self.aclose()
        except Exception:
            if exc is None:
                raise

    async def aclose(self) -> None:
        await self._client.aclose()

    async def generate[OutputT: BaseModel](
        self, request: LLMRequest, response_model: type[OutputT]
    ) -> LLMResponse[OutputT]:
        if self._active:
            raise RuntimeError("an observation invocation is already outstanding")
        if self._scope is None:
            raise RuntimeError("set the observation scope before generation")
        turn_ref, stage = self._scope
        self._active = True
        self._generate_attempts += 1
        posts_before = self.chat_post_attempts
        self._transport.request_sha256 = None
        result: LLMResponse[OutputT] | None = None
        failure: BaseException | None = None
        try:
            started = monotonic()
        except Exception:
            started = None
        try:
            result = await self._client.generate(request, response_model)
            return result
        except BaseException as error:
            failure = error
            raise
        finally:
            try:
                if started is not None:
                    elapsed = monotonic() - started
                    metadata = None
                    if result is not None:
                        metadata = result.metadata
                    elif isinstance(failure, (LLMResponseError, LLMGenerationInterruptedError)):
                        metadata = getattr(failure, "metadata", None)
                    self._records.append(
                        OllamaObservation(
                            case_ref=self._case_ref,
                            turn_ref=turn_ref,
                            stage=stage,
                            generate_attempt=self._generate_attempts,
                            chat_post_attempts=self.chat_post_attempts - posts_before,
                            request_sha256=self._transport.request_sha256,
                            elapsed_seconds=elapsed,
                            technical_code=_technical_code(failure),
                            response_metrics=_response_metrics(metadata),
                        )
                    )
            except Exception:
                # A missing record contributes to dropped_records on completion.
                pass
            finally:
                self._active = False
