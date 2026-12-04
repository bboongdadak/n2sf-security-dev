"""Serve Developer Demo, local analysis streams, and synthetic graph previews."""

import asyncio
import json
import re
from collections.abc import Callable
from dataclasses import fields
from http import HTTPStatus
from http.client import LineTooLong
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BufferedReader, RawIOBase
from pathlib import Path
from socket import socket
from threading import Lock
from time import monotonic
from uuid import UUID, uuid4

from dev_demo_aggregation import _SCENARIOS, preview_aggregation
from extraction_cases import load_cases, load_phase55_cases
from pydantic import BaseModel

from security_engine.core.extraction import AnalysisTrace, InformationAnalyzer
from security_engine.core.llm import (
    LLMClient,
    LLMConfigurationError,
    LLMRequest,
    LLMResponse,
    OllamaClient,
    OllamaSettings,
)
from security_engine.core.models import (
    AnalysisResult,
    InputContext,
    InputData,
    InputDirection,
    LiteralValue,
)

HOST = "127.0.0.1"
PORT = 8080
MAX_TEXT_BYTES = 16 * 1024
MAX_REQUEST_BYTES = 100 * 1024
MAX_HEADER_BYTES = 32 * 1024
REQUEST_SECONDS = 5.0
ANALYSIS_SECONDS = 180.0
MODELS = {
    "qwen3:4b-instruct-2507-q4_K_M": "Qwen3 4B",
    "qwen3:1.7b-q4_K_M": "Qwen3 1.7B",
}
ASSETS = {
    "/": ("index.html", "text/html"),
    "/index.html": ("index.html", "text/html"),
    "/aggregation": ("aggregation.html", "text/html"),
    "/style.css": ("style.css", "text/css"),
    "/app.js": ("app.js", "text/javascript"),
    "/aggregation.js": ("aggregation.js", "text/javascript"),
}
DEV_DEMO = Path(__file__).resolve().parents[1] / "dev_demo"
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("invalid JSON constant")


def _json_default(value: object) -> object:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, UUID):
        return str(value)
    return {field.name: getattr(value, field.name) for field in fields(value)}


def _encode(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, default=_json_default).encode(
        "utf-8"
    )


def _trace_payload(trace: AnalysisTrace, raw_enabled: bool) -> dict:
    payload = {field.name: getattr(trace, field.name) for field in fields(trace)}
    payload["chunks"] = [
        {
            field.name: getattr(chunk, field.name)
            for field in fields(chunk)
            if field.name != "raw" or raw_enabled
        }
        for chunk in trace.chunks
    ]
    return payload


def _result_payload(
    result: AnalysisResult, trace: AnalysisTrace, model: str, raw_enabled: bool
) -> dict:
    return {
        "type": "result",
        "model": model,
        "raw_enabled": raw_enabled,
        "result": result,
        "result_json": result.model_dump_json(indent=2),
        "trace": _trace_payload(trace, raw_enabled),
        "display_values": {
            "statements": {
                str(statement.statement_id): (
                    json.dumps(statement.object.value)
                    if isinstance(statement.object.value, bool)
                    else str(statement.object.value)
                )
                for statement in result.statements
                if isinstance(statement.object, LiteralValue)
            },
            "rule_candidates": [str(item.normalized_value) for item in trace.rule_candidates],
            "normalizations": [str(item.normalized_value) for item in trace.normalizations],
        },
    }


class RequestReader(RawIOBase):
    """Apply one wall-clock deadline to the request headers and body."""

    def __init__(self, connection: socket) -> None:
        self.connection = connection
        self.deadline = monotonic() + REQUEST_SECONDS
        self.header_allowance = MAX_HEADER_BYTES
        self.headers_finished = False

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError
        self.connection.settimeout(remaining)
        if self.headers_finished:
            return self.connection.recv_into(buffer)
        if self.header_allowance <= 0:
            raise LineTooLong("request headers")
        count = self.connection.recv_into(memoryview(buffer)[: self.header_allowance])
        self.header_allowance -= count
        return count


class ProgressClient:
    """Observe actual generation calls without capturing or replaying the requests."""

    def __init__(self, client: LLMClient, progress: Callable[..., None]) -> None:
        self.client = client
        self.progress = progress
        self.calls = 0

    async def generate[OutputT: BaseModel](
        self, request: LLMRequest, response_model: type[OutputT]
    ) -> LLMResponse[OutputT]:
        self.calls += 1
        self.progress("llm", call=self.calls)
        response = await self.client.generate(request, response_model)
        self.progress("validation", call=self.calls)
        return response

    async def aclose(self) -> None:
        await self.client.aclose()


class RequestError(Exception):
    def __init__(self, status: HTTPStatus, code: str) -> None:
        self.status = status
        self.code = code


class ClientDisconnected(Exception):
    pass


class DevDemoServer(ThreadingHTTPServer):
    def __init__(self, port: int = PORT, *, settings: OllamaSettings | None = None) -> None:
        self.settings = OllamaSettings.from_env() if settings is None else settings
        development = (case for case in load_phase55_cases() if case.split == "phase55-development")
        self.cases = {case.id: case for case in (*load_cases(), *development)}
        self.analysis_lock = Lock()
        super().__init__((HOST, port), DevDemoHandler)
        self.host = f"{HOST}:{self.server_port}"
        self.origin = f"http://{self.host}"

    def handle_error(self, request, client_address) -> None:
        # Request targets and exception text may contain submitted content.
        pass


class DevDemoHandler(BaseHTTPRequestHandler):
    server: DevDemoServer

    def setup(self) -> None:
        super().setup()
        self.rfile.close()
        self.reader = RequestReader(self.connection)
        self.rfile = BufferedReader(self.reader)

    def log_message(self, format, *args) -> None:
        pass

    def send_error(self, code, message=None, explain=None) -> None:
        if code == HTTPStatus.NOT_IMPLEMENTED:
            self._error(HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed")
        else:
            self._error(code, "invalid_request")

    def _headers(self, status: int, content_type: str, length: int | None = None) -> None:
        self.close_connection = True
        self.connection.settimeout(REQUEST_SECONDS)
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        if length is not None:
            self.send_header("Content-Length", str(length))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()

    def _send(self, status: HTTPStatus, content_type: str, body: bytes) -> None:
        self._headers(status, content_type, len(body))
        self.wfile.write(body)

    def _error(self, status: HTTPStatus, code: str) -> None:
        self._send(status, "application/json", _encode({"type": "error", "code": code}))

    def _check_origin(self) -> None:
        if self.request_version not in {"HTTP/1.0", "HTTP/1.1"} or self.headers.defects:
            raise RequestError(HTTPStatus.BAD_REQUEST, "invalid_request")
        if self.headers.get_all("Host") != [self.server.host]:
            raise RequestError(HTTPStatus.FORBIDDEN, "invalid_host")
        origins = self.headers.get_all("Origin")
        if (self.command == "POST" or origins is not None) and origins != [self.server.origin]:
            raise RequestError(HTTPStatus.FORBIDDEN, "invalid_origin")

    def do_GET(self) -> None:
        try:
            self._check_origin()
        except RequestError as error:
            self._error(error.status, error.code)
            return
        if self.path == "/api/config":
            config = {
                "models": [{"id": model, "label": label} for model, label in MODELS.items()],
                "cases": [
                    {"id": case.id, "split": case.split, "tags": case.tags, "text": case.text}
                    for case in self.server.cases.values()
                ],
                "maxTextBytes": MAX_TEXT_BYTES,
                "maxAnalysisSeconds": ANALYSIS_SECONDS,
            }
            self._send(HTTPStatus.OK, "application/json", _encode(config))
        elif self.path in ASSETS:
            filename, content_type = ASSETS[self.path]
            self._send(HTTPStatus.OK, content_type, (DEV_DEMO / filename).read_bytes())
        else:
            self._error(HTTPStatus.NOT_FOUND, "not_found")

    def _read_json(self) -> object:
        unsupported = ("Transfer-Encoding", "Content-Encoding", "Expect")
        if any(self.headers.get_all(name) for name in unsupported):
            raise RequestError(HTTPStatus.BAD_REQUEST, "invalid_framing")
        content_types = self.headers.get_all("Content-Type", [])
        if len(content_types) != 1 or not re.fullmatch(
            r"application/json(?:\s*;\s*charset\s*=\s*(?:utf-8|\"utf-8\"))?",
            content_types[0].strip(),
            re.I | re.ASCII,
        ):
            raise RequestError(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "invalid_content_type")
        lengths = self.headers.get_all("Content-Length", [])
        if not lengths:
            raise RequestError(HTTPStatus.LENGTH_REQUIRED, "length_required")
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,20}", lengths[0]):
            raise RequestError(HTTPStatus.BAD_REQUEST, "invalid_framing")
        length = int(lengths[0])
        if length > MAX_REQUEST_BYTES:
            raise RequestError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request_too_large")
        try:
            self.reader.headers_finished = True
            body = self.rfile.read(length)
            if monotonic() >= self.reader.deadline:
                raise TimeoutError
            if len(body) != length:
                raise ValueError
            return json.loads(
                body.decode("utf-8"),
                object_pairs_hook=_unique_keys,
                parse_constant=_reject_constant,
            )
        except TimeoutError:
            raise RequestError(HTTPStatus.REQUEST_TIMEOUT, "request_timeout") from None
        except (ValueError, RecursionError):
            raise RequestError(HTTPStatus.BAD_REQUEST, "invalid_json") from None

    def _request_fields(self) -> tuple[str, str, bool]:
        request = self._read_json()
        allowed = {"model", "text", "case_id", "show_raw"}
        if not isinstance(request, dict) or request.keys() - allowed:
            raise RequestError(HTTPStatus.BAD_REQUEST, "invalid_fields")
        model = request.get("model")
        if not isinstance(model, str) or model not in MODELS:
            raise RequestError(HTTPStatus.BAD_REQUEST, "invalid_model")
        text = request.get("text")
        if not isinstance(text, str) or not text.strip():
            raise RequestError(HTTPStatus.BAD_REQUEST, "invalid_text")
        try:
            text_size = len(text.encode("utf-8"))
        except UnicodeEncodeError:
            raise RequestError(HTTPStatus.BAD_REQUEST, "invalid_text") from None
        if text_size > MAX_TEXT_BYTES:
            raise RequestError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "text_too_large")
        case_id = request.get("case_id")
        if case_id is not None and (
            not isinstance(case_id, str) or case_id not in self.server.cases
        ):
            raise RequestError(HTTPStatus.BAD_REQUEST, "invalid_case")
        show_raw = request.get("show_raw", False)
        if not isinstance(show_raw, bool):
            raise RequestError(HTTPStatus.BAD_REQUEST, "invalid_fields")
        if show_raw and (case_id is None or self.server.cases[case_id].text != text):
            raise RequestError(HTTPStatus.BAD_REQUEST, "raw_not_allowed")
        return model, text, show_raw

    def _preview_scenario(self) -> str:
        request = self._read_json()
        if not isinstance(request, dict) or request.keys() != {"scenario_id"}:
            raise RequestError(HTTPStatus.BAD_REQUEST, "invalid_fields")
        scenario_id = request["scenario_id"]
        if not isinstance(scenario_id, str) or scenario_id not in _SCENARIOS:
            raise RequestError(HTTPStatus.BAD_REQUEST, "invalid_scenario")
        return scenario_id

    def do_POST(self) -> None:
        is_preview = self.path == "/api/aggregation/preview"
        try:
            self._check_origin()
            if is_preview:
                scenario_id = self._preview_scenario()
            elif self.path == "/api/analyze":
                model, text, raw_enabled = self._request_fields()
            else:
                raise RequestError(HTTPStatus.NOT_FOUND, "not_found")
        except RequestError as error:
            self._error(error.status, error.code)
            return
        if not self.server.analysis_lock.acquire(blocking=False):
            self._error(HTTPStatus.CONFLICT, "analysis_busy")
            return
        try:
            if is_preview:
                self._send_aggregation_preview(scenario_id)
            else:
                self._headers(HTTPStatus.OK, "application/x-ndjson")
                self._stream_analysis(model, text, raw_enabled)
        except (OSError, ClientDisconnected):
            pass  # A disconnected client has no response channel.
        finally:
            self.server.analysis_lock.release()

    def _send_aggregation_preview(self, scenario_id: str) -> None:
        started = monotonic()
        try:
            body = preview_aggregation(scenario_id)
            if monotonic() - started >= ANALYSIS_SECONDS:
                raise TimeoutError
        except TimeoutError:
            self._error(HTTPStatus.SERVICE_UNAVAILABLE, "analysis_timeout")
        except Exception:
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "analysis_error")
        else:
            self._send(HTTPStatus.OK, "application/json", body)

    def _event(self, encoded_event: bytes) -> None:
        try:
            self.wfile.write(encoded_event + b"\n")
            self.wfile.flush()
        except OSError:
            raise ClientDisconnected from None

    def _stream_analysis(self, model: str, text: str, raw_enabled: bool) -> None:
        started = monotonic()

        def progress(stage: str, **details) -> None:
            self._event(
                _encode(
                    {
                        "type": "progress",
                        "stage": stage,
                        "elapsed_seconds": monotonic() - started,
                        **details,
                    }
                )
            )

        async def run() -> tuple[AnalysisResult, AnalysisTrace]:
            source = InputData(
                input_id=uuid4(),
                context=InputContext(request_id=uuid4(), direction=InputDirection.INPUT),
                text=text,
            )
            settings = self.server.settings.model_copy(update={"model": model})
            deadline = started + ANALYSIS_SECONDS
            async with asyncio.timeout_at(deadline), OllamaClient(settings) as llm:
                analyzer = InformationAnalyzer(ProgressClient(llm, progress))
                return await analyzer.analyze_with_trace(source, capture_raw=raw_enabled)

        try:
            progress("started")
            result, trace = asyncio.run(run())
            event = _encode(_result_payload(result, trace, model, raw_enabled))
            if monotonic() - started >= ANALYSIS_SECONDS:
                raise TimeoutError
        except TimeoutError:
            event = _encode({"type": "error", "code": "analysis_timeout"})
        except ClientDisconnected:
            raise
        except Exception:
            event = _encode({"type": "error", "code": "analysis_error"})
        self._event(event)


def main() -> None:
    try:
        server = DevDemoServer()
    except (OSError, LLMConfigurationError):
        message = "Developer Demo startup failed. Check the local port and LLM settings."
        raise SystemExit(message) from None
    print(f"Developer Demo: {server.origin}", flush=True)
    with server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
