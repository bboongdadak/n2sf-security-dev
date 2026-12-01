import asyncio
import json
import logging
import traceback
from collections.abc import AsyncIterator, Awaitable, Callable
from enum import StrEnum
from typing import Self
from uuid import UUID

import httpx
import pytest
from pydantic import BaseModel, ConfigDict, Field, model_validator

from security_engine.core.llm import (
    LLMClient,
    LLMConnectionError,
    LLMGenerationInterruptedError,
    LLMHTTPError,
    LLMMessage,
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

FAKE_PRIVATE_VALUE = "TEST-ONLY-PRIVATE-97ab"
REQUEST = LLMRequest(
    messages=(
        LLMMessage(role="system", content="합성 요청을 처리합니다."),
        LLMMessage(role="user", content=f"  {FAKE_PRIVATE_VALUE}\n"),
    )
)


class Output(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: str
    number: int


def _chat_envelope(request: httpx.Request, **fields: object) -> dict[str, object]:
    return {
        "model": json.loads(request.content)["model"],
        "done": True,
        "done_reason": "stop",
        "message": {
            "role": "assistant",
            "content": json.dumps({"value": FAKE_PRIVATE_VALUE, "number": 7}),
        },
        **fields,
    }


def _transport_for(
    handle_chat: Callable[[httpx.Request], httpx.Response | Awaitable[httpx.Response]],
) -> httpx.MockTransport:
    async def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            assert request.method == "GET"
            assert request.content == b""
            return httpx.Response(200, json={"version": "0.40.19"})
        assert request.url.path == "/api/chat"
        assert request.method == "POST"
        response = handle_chat(request)
        if isinstance(response, httpx.Response):
            return response
        return await response

    return httpx.MockTransport(handle)


def _generate(
    transport: httpx.MockTransport, settings: OllamaSettings | None = None
) -> LLMResponse[Output]:
    async def run() -> LLMResponse[Output]:
        async with OllamaClient(settings or OllamaSettings(), transport=transport) as client:
            return await client.generate(REQUEST, Output)

    return asyncio.run(run())


def test_generate_reuses_client_and_returns_metadata(caplog):
    caplog.set_level(logging.INFO)
    model = "qwen3:1.7b-q4_K_M"
    requests: list[httpx.Request] = []
    close_count = 0

    class CloseTrackingTransport(httpx.MockTransport):
        async def aclose(self) -> None:
            nonlocal close_count
            close_count += 1

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.url.host == "::1"
        assert request.url.port == 11434
        assert request.headers["accept-encoding"] == "identity"
        assert "authorization" not in request.headers
        assert "cookie" not in request.headers
        assert request.extensions["timeout"]["connect"] == 3.0
        assert request.extensions["timeout"]["read"] == 100.0
        if request.url.path == "/api/version":
            return httpx.Response(
                200,
                json={"version": "0.40.19"},
                headers={"Set-Cookie": "irrelevant=server-value"},
            )
        assert request.headers["content-type"] == "application/json"
        assert json.loads(request.content) == {
            "model": f"{model}:local",
            "messages": [
                {"role": "system", "content": "합성 요청을 처리합니다."},
                {"role": "user", "content": f"  {FAKE_PRIVATE_VALUE}\n"},
            ],
            "format": Output.model_json_schema(),
            "stream": False,
            "think": False,
            "truncate": False,
            "shift": False,
            "options": {"num_gpu": 0, "num_ctx": 4096, "num_predict": 512, "temperature": 0},
        }
        return httpx.Response(
            200,
            json=_chat_envelope(
                request,
                total_duration=42,
                load_duration=3,
                prompt_eval_duration=8,
                eval_duration=31,
                prompt_eval_count=9,
                prompt_eval_cached_count=2,
                eval_count=7,
            ),
            extensions={
                "reason_phrase": FAKE_PRIVATE_VALUE.encode(),
                "http_version": FAKE_PRIVATE_VALUE.encode(),
            },
        )

    async def run() -> None:
        settings = OllamaSettings(base_url="http://[::1]:11434/", model=model)
        transport = CloseTrackingTransport(handler)
        async with OllamaClient(settings, transport=transport) as ollama:
            client: LLMClient = ollama
            for _ in range(2):
                result = await client.generate(REQUEST, Output)
                assert isinstance(result.output, Output)
                assert result.output == Output(value=FAKE_PRIVATE_VALUE, number=7)
                assert result.metadata.model == model
                assert result.metadata.elapsed_seconds > 0
                assert result.metadata.total_duration_ns == 42
                assert result.metadata.load_duration_ns == 3
                assert result.metadata.prompt_eval_duration_ns == 8
                assert result.metadata.eval_duration_ns == 31
                assert result.metadata.input_tokens == 9
                assert result.metadata.cached_input_tokens == 2
                assert result.metadata.output_tokens == 7
                assert FAKE_PRIVATE_VALUE not in repr(result)
            assert close_count == 0
        await client.aclose()
        assert close_count == 1
        with pytest.raises(LLMRequestError):
            await client.generate(REQUEST, Output)

    asyncio.run(run())
    assert [request.url.path for request in requests] == ["/api/version", "/api/chat"] * 2
    assert FAKE_PRIVATE_VALUE not in repr(REQUEST)
    assert FAKE_PRIVATE_VALUE not in repr(REQUEST.messages[-1])
    assert FAKE_PRIVATE_VALUE not in caplog.text


def test_chat_request_limit_uses_serialized_utf8_bytes_before_any_http_request():
    limit = 128 * 1024
    prefix = '한"\\\n' * 1024
    paths = []
    bodies = []

    def handle(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.40.19"})
        bodies.append(request.content)
        return httpx.Response(200, json=_chat_envelope(request))

    def make_request(content: str) -> LLMRequest:
        return LLMRequest(messages=(LLMMessage(role="user", content=content),))

    async def run() -> None:
        async with OllamaClient(OllamaSettings(), transport=httpx.MockTransport(handle)) as client:
            await client.generate(make_request(prefix), Output)
            content_at_limit = prefix + "x" * (limit - len(bodies[0]))
            result = await client.generate(make_request(content_at_limit), Output)
            assert result.output.number == 7
            assert len(bodies[1]) == limit
            assert "한".encode() in bodies[1]
            assert b"\\n" in bodies[1]
            assert json.loads(bodies[1])["messages"][0]["content"] == content_at_limit

            paths.clear()
            with pytest.raises(LLMRequestError):
                await client.generate(make_request(content_at_limit + "x"), Output)
            assert paths == []

    asyncio.run(run())


def test_chat_request_limit_includes_response_schema():
    class LargeSchemaOutput(BaseModel):
        value: str = Field(description=FAKE_PRIVATE_VALUE + "x" * (128 * 1024))

    def handle(_request: httpx.Request) -> httpx.Response:
        pytest.fail("An oversized request must be rejected before any HTTP access")

    async def run() -> None:
        async with OllamaClient(OllamaSettings(), transport=httpx.MockTransport(handle)) as client:
            with pytest.raises(LLMRequestError) as raised:
                await client.generate(REQUEST, LargeSchemaOutput)
        assert raised.value.__context__ is None
        assert FAKE_PRIVATE_VALUE not in "".join(traceback.format_exception(raised.value))

    asyncio.run(run())


def test_typed_json_output_invokes_caller_validator_once():
    class Choice(StrEnum):
        READY = "ready"

    class Details(BaseModel):
        labels: dict[str, int]

    class TypedOutput(BaseModel):
        identifier: UUID
        choice: Choice
        counts: tuple[int, ...]
        details: Details

        @model_validator(mode="after")
        def increment_count(self) -> Self:
            self.counts = (*self.counts, 2)
            return self

    identifier = UUID("12345678-1234-4321-abcd-1234567890ab")
    content = json.dumps(
        {
            "identifier": str(identifier),
            "choice": "ready",
            "counts": [1],
            "details": {"labels": {"synthetic-label": 3}},
        }
    )

    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json=_chat_envelope(request, message={"role": "assistant", "content": content})
        )

    async def run() -> None:
        async with OllamaClient(OllamaSettings(), transport=_transport_for(handle)) as client:
            result = await client.generate(REQUEST, TypedOutput)
            assert result.output.identifier == identifier
            assert result.output.choice is Choice.READY
            assert result.output.counts == (1, 2)
            assert result.output.details.labels == {"synthetic-label": 3}
            assert result.metadata.input_tokens is None
            assert result.metadata.output_tokens is None
            assert result.metadata.total_duration_ns is None

    asyncio.run(run())


@pytest.mark.parametrize(
    ("root_extra", "nested_extra", "extra_at_root"),
    [
        (None, None, True),
        ("allow", None, True),
        (None, None, False),
        (None, "allow", False),
        (None, "ignore", False),
    ],
    ids=["root-default", "root-allow", "nested-default", "nested-allow", "nested-ignore"],
)
def test_rejects_undeclared_fields_at_each_response_model_level(
    root_extra, nested_extra, extra_at_root
):
    class Details(BaseModel):
        model_config = ConfigDict(extra=nested_extra)

        quantity: int

    class NestedOutput(BaseModel):
        model_config = ConfigDict(extra=root_extra)

        details: tuple[Details, ...]

    details = {"quantity": 7}
    output = {"details": [details]}
    target = output if extra_at_root else details
    target[FAKE_PRIVATE_VALUE] = 1

    def handle(request: httpx.Request) -> httpx.Response:
        message = {"role": "assistant", "content": json.dumps(output)}
        return httpx.Response(200, json=_chat_envelope(request, message=message))

    async def run() -> None:
        async with OllamaClient(OllamaSettings(), transport=_transport_for(handle)) as client:
            with pytest.raises(LLMResponseError) as raised:
                await client.generate(REQUEST, NestedOutput)
        assert raised.value.stage == "schema"
        assert raised.value.__context__ is None
        assert FAKE_PRIVATE_VALUE not in "".join(traceback.format_exception(raised.value))

    asyncio.run(run())


@pytest.mark.parametrize(
    ("network_error", "error_class", "stage"),
    [
        (httpx.ConnectError, LLMConnectionError, None),
        (httpx.ReadError, LLMTransportError, None),
        (httpx.RemoteProtocolError, LLMTransportError, None),
        (httpx.ConnectTimeout, LLMTimeoutError, "connect"),
        (httpx.ReadTimeout, LLMTimeoutError, "read"),
        (httpx.WriteTimeout, LLMTimeoutError, "write"),
        (httpx.PoolTimeout, LLMTimeoutError, "pool"),
    ],
)
def test_sanitizes_network_exception_without_retry(network_error, error_class, stage, caplog):
    calls = 0

    def handle(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise network_error(FAKE_PRIVATE_VALUE, request=request)

    with pytest.raises(error_class) as raised:
        _generate(_transport_for(handle))
    assert getattr(raised.value, "stage", None) == stage
    assert calls == 1
    assert raised.value.__context__ is None
    assert FAKE_PRIVATE_VALUE not in caplog.text
    assert FAKE_PRIVATE_VALUE not in "".join(traceback.format_exception(raised.value))


@pytest.mark.parametrize("status", [302, 307, 404, 429, 500])
def test_unsuccessful_status_and_redirects_have_sanitized_diagnostics(status, caplog):
    caplog.set_level(logging.INFO)
    destinations = []

    def handle(request: httpx.Request) -> httpx.Response:
        destinations.append(request.url.host)
        return httpx.Response(
            status,
            headers={"Location": f"http://external.invalid/{FAKE_PRIVATE_VALUE}"},
            text=FAKE_PRIVATE_VALUE,
            extensions={"reason_phrase": FAKE_PRIVATE_VALUE.encode()},
        )

    with pytest.raises(LLMHTTPError) as raised:
        _generate(_transport_for(handle))
    assert raised.value.status_code == status
    assert destinations == ["127.0.0.1"]
    assert FAKE_PRIVATE_VALUE not in caplog.text
    assert FAKE_PRIVATE_VALUE not in "".join(traceback.format_exception(raised.value))


def test_malformed_redirect_location_is_never_parsed():
    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(307, headers={"Location": "http://[invalid]:not-a-port/"})

    with pytest.raises(LLMHTTPError) as raised:
        _generate(_transport_for(handle))
    assert raised.value.status_code == 307


@pytest.mark.parametrize(
    "version", [{"version": "0.40.18"}, {}, {"version": "0.40.19", "error": "unavailable"}]
)
def test_rejects_unsupported_server_before_transmitting_prompt(version):
    requests = []

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=version)

    with pytest.raises(LLMServerVersionError):
        _generate(httpx.MockTransport(handle))
    assert [(request.url.path, request.content) for request in requests] == [("/api/version", b"")]


@pytest.mark.parametrize(
    ("content", "stage"),
    [
        ('{"value":', "json"),
        ('{"value":"x","number":1,"number":2}', "json"),
        ('{"value":"x","number":NaN}', "json"),
        ('{"value":"x","number":1e400}', "json"),
        ('{"value":"x","number":"7"}', "schema"),
        ('{"value":"x"}', "schema"),
        ('{"value":"x","number":7,"TEST-ONLY-PRIVATE-97ab":1}', "schema"),
    ],
)
def test_sanitizes_inner_json_and_schema_errors(content, stage, caplog):
    caplog.set_level(logging.INFO)

    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=_chat_envelope(
                request,
                prompt_eval_count=19,
                eval_count=12,
                message={"role": "assistant", "content": content},
            ),
        )

    with pytest.raises(LLMResponseError) as raised:
        _generate(_transport_for(handle))
    assert raised.value.stage == stage
    assert raised.value.metadata.input_tokens == 19
    assert raised.value.metadata.output_tokens == 12
    assert raised.value.__context__ is None
    assert FAKE_PRIVATE_VALUE not in caplog.text
    assert FAKE_PRIVATE_VALUE not in "".join(traceback.format_exception(raised.value))


@pytest.mark.parametrize(
    "fields",
    [
        {"done": 1},
        {"done_reason": None},
        {"done_reason": 1},
        {"message": "unexpected"},
        {"message": {"role": "tool", "content": "{}"}},
        {"message": {"role": "assistant", "content": 7}},
        {"message": {"role": "assistant", "content": "{}", "tool_calls": [{"function": {}}]}},
        {"model": "different-model:local"},
        {"error": FAKE_PRIVATE_VALUE},
        {"remote_host": "external.invalid"},
        {"remote_model": "cloud-model"},
        {"eval_count": -1},
        {"prompt_eval_count": "5"},
        {"total_duration": True},
    ],
)
def test_rejects_malformed_or_out_of_scope_envelope(fields):
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_chat_envelope(request, **fields))

    with pytest.raises(LLMResponseError) as raised:
        _generate(_transport_for(handle))
    assert raised.value.stage == "envelope"
    assert raised.value.metadata is None
    assert FAKE_PRIVATE_VALUE not in "".join(traceback.format_exception(raised.value))


@pytest.mark.parametrize("body", [b"[]", b"\xff", b'{"done":true,"done":false}', b"{" * 10])
def test_rejects_malformed_outer_json(body):
    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body)

    with pytest.raises(LLMResponseError) as raised:
        _generate(_transport_for(handle))
    assert raised.value.stage == "envelope"


@pytest.mark.parametrize(
    "done,reason", [(False, None), (True, "length"), (True, "unknown"), (True, "")]
)
def test_reports_interruption_before_parsing_partial_content(done, reason):
    def handle(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=_chat_envelope(
                request,
                done=done,
                done_reason=reason,
                eval_count=512,
                message={"role": "assistant", "content": FAKE_PRIVATE_VALUE},
            ),
        )

    with pytest.raises(LLMGenerationInterruptedError) as raised:
        _generate(_transport_for(handle))
    if done:
        assert raised.value.metadata.output_tokens == 512
    else:
        assert raised.value.metadata is None
    assert FAKE_PRIVATE_VALUE not in str(raised.value)


def test_omitted_done_reason_reports_interruption():
    def handle(request: httpx.Request) -> httpx.Response:
        envelope = _chat_envelope(request)
        del envelope["done_reason"]
        return httpx.Response(200, json=envelope)

    with pytest.raises(LLMGenerationInterruptedError):
        _generate(_transport_for(handle))


def test_total_deadline_cancels_and_closes_partial_stream():
    closed = False

    class StalledBody(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b'{"message":'
            await asyncio.Event().wait()

        async def aclose(self) -> None:
            nonlocal closed
            closed = True

    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=StalledBody())

    with pytest.raises(LLMTimeoutError) as raised:
        _generate(_transport_for(handle), OllamaSettings(timeout_seconds=0.05))
    assert raised.value.stage == "total"
    assert closed


def test_total_deadline_takes_priority_over_synchronous_validation_failure(monkeypatch):
    async def run() -> None:
        loop = asyncio.get_running_loop()
        real_time = loop.time
        elapsed_during_validation = 0.0
        monkeypatch.setattr(loop, "time", lambda: real_time() + elapsed_during_validation)

        class InvalidOutput(BaseModel):
            value: str
            number: int

            @model_validator(mode="after")
            def reject(self) -> Self:
                nonlocal elapsed_during_validation
                elapsed_during_validation = 11.0
                raise ValueError(FAKE_PRIVATE_VALUE)

        def handle(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=_chat_envelope(request))

        settings = OllamaSettings(timeout_seconds=10)
        async with OllamaClient(settings, transport=_transport_for(handle)) as client:
            with pytest.raises(LLMTimeoutError) as raised:
                await client.generate(REQUEST, InvalidOutput)
        assert elapsed_during_validation == 11.0
        assert raised.value.stage == "total"
        assert raised.value.__context__ is None

    asyncio.run(run())


def test_requests_are_serial_and_external_cancellation_propagates():
    async def run() -> None:
        first_request_started = asyncio.Event()
        second_task_started = asyncio.Event()
        calls = 0

        async def handle(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            if calls == 1:
                first_request_started.set()
                await asyncio.Event().wait()
            return httpx.Response(200, json=_chat_envelope(request))

        async with OllamaClient(OllamaSettings(), transport=_transport_for(handle)) as client:
            first = asyncio.create_task(client.generate(REQUEST, Output))
            await first_request_started.wait()

            async def second_request() -> LLMResponse[Output]:
                second_task_started.set()
                return await client.generate(REQUEST, Output)

            second = asyncio.create_task(second_request())
            await second_task_started.wait()
            assert calls == 1
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            assert (await second).output.number == 7
            assert calls == 2

    asyncio.run(run())


def test_success_body_limit_closes_stream():
    closed = False

    class TooLarge(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b" " * (1024 * 1024)
            yield b" "
            pytest.fail("The oversized body should have already been rejected")

        async def aclose(self) -> None:
            nonlocal closed
            closed = True

    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=TooLarge())

    with pytest.raises(LLMResponseError) as raised:
        _generate(_transport_for(handle))
    assert raised.value.stage == "envelope"
    assert closed


def test_unexpected_response_encoding_is_rejected_before_iteration():
    class CompressedStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield pytest.fail("The encoded body should not have been read")

    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=CompressedStream(), headers={"Content-Encoding": "gzip"})

    with pytest.raises(LLMResponseError) as raised:
        _generate(_transport_for(handle))
    assert raised.value.stage == "envelope"


def test_sanitizes_close_failures_without_exception_chain():
    class FailingCloseTransport(httpx.MockTransport):
        async def aclose(self) -> None:
            raise OSError(FAKE_PRIVATE_VALUE)

    async def run() -> None:
        transport = FailingCloseTransport(lambda _request: pytest.fail("Unexpected HTTP request"))
        client = OllamaClient(OllamaSettings(), transport=transport)
        with pytest.raises(LLMTransportError) as raised:
            await client.aclose()
        assert raised.value.__context__ is None
        assert FAKE_PRIVATE_VALUE not in str(raised.value)

    asyncio.run(run())
