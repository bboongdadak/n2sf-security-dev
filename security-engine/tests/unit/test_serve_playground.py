import asyncio
import importlib
import json
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path
from threading import Event

import httpx
import pytest

from security_engine.core.llm import OllamaClient, OllamaSettings
from security_engine.core.models import AnalysisResult

EMPTY = {"entities": [], "relations": [], "attributes": []}
SYNTHETIC = "별모래부서는 잎새정보시스템을 운영한다."


class MemoryConnection:
    """Keep the HTTP framing and handler tests independent of TCP permissions."""

    def __init__(self, request):
        self.request = BytesIO(request)
        self.response = BytesIO()

    def makefile(self, mode, size):
        return BytesIO()

    def settimeout(self, seconds):
        assert seconds > 0

    def recv_into(self, buffer):
        return self.request.readinto(buffer)

    def sendall(self, body):
        self.response.write(body)


@pytest.fixture
def playground(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    return importlib.import_module("serve_playground")


@pytest.fixture
def server(playground, monkeypatch):
    def init(http_server, address, handler):
        http_server.server_address = address
        http_server.server_port = address[1]

    monkeypatch.setattr(playground.ThreadingHTTPServer, "__init__", init)
    return playground.PlaygroundServer(settings=OllamaSettings())


def http(server, target, *, method="GET", fields=(), body=b"", host=None):
    host = [("Host", server.host)] if host is None else host
    request = f"{method} {target} HTTP/1.1\r\n"
    request += "".join(f"{name}: {value}\r\n" for name, value in [*host, *fields]) + "\r\n"
    connection = MemoryConnection(request.encode("ascii") + body)
    server_module = importlib.import_module("serve_playground")
    server_module.PlaygroundHandler(connection, ("127.0.0.1", 1), server)
    head, _, payload = connection.response.getvalue().partition(b"\r\n\r\n")
    status_line, *lines = head.decode("ascii").split("\r\n")
    headers = dict(line.split(": ", 1) for line in lines)
    return int(status_line.split()[1]), headers, payload


def post(server, body=None, *, fields=None, host=None, **params):
    if body is None:
        body = json.dumps({"text": SYNTHETIC, "model": OllamaSettings().model, **params}).encode()
    if fields is None:
        fields = [
            ("Origin", server.origin),
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
        ]
    return http(server, "/api/analyze", method="POST", fields=fields, body=body, host=host)


def parse_events(response):
    status, headers, body = response
    assert status == 200
    assert headers["Content-Type"] == "application/x-ndjson; charset=utf-8"
    assert headers["Cache-Control"] == "no-store"
    assert headers["X-Content-Type-Options"] == "nosniff"
    return [json.loads(line) for line in body.splitlines()]


def mock_ollama(playground, monkeypatch, output=EMPTY):
    requests = []

    async def respond(request):
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.40.19"})
        assert request.url.path == "/api/chat"
        payload = json.loads(request.content)
        requests.append((payload["model"], json.loads(payload["messages"][1]["content"])["source"]))
        response = await output() if callable(output) else output
        if isinstance(response, httpx.Response):
            return response
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "done": True,
                "done_reason": "stop",
                "prompt_eval_count": 125,
                "eval_count": 25,
                "message": {"role": "assistant", "content": json.dumps(response)},
            },
        )

    monkeypatch.setattr(
        playground,
        "OllamaClient",
        lambda settings: OllamaClient(settings, transport=httpx.MockTransport(respond)),
    )
    return requests


def test_loopback_default_config_and_http_policy(server):
    assert server.server_address == ("127.0.0.1", 8080)
    status, headers, body = http(server, "/api/config")
    assert status == 200
    assert headers["Content-Security-Policy"] == (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
    assert headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert headers["Cache-Control"] == "no-store"
    assert not any(name.startswith("Access-Control-") for name in headers)
    config = json.loads(body)
    assert config["maxTextBytes"] >= max(len(case["text"].encode()) for case in config["cases"])
    assert config["maxAnalysisSeconds"] == 180
    assert len(config["cases"]) == len(server.cases)
    new_cases = [case for case in config["cases"] if case["split"].startswith("phase55-")]
    assert {case["split"] for case in new_cases} == {"phase55-development"}
    assert any(case["id"] == "phase55-dev-mixed-operation" for case in new_cases)
    assert config["models"][0]["id"] == OllamaSettings().model
    assert config["models"][1]["id"] == "qwen3:1.7b-q4_K_M"
    assert http(server, "/scripts/serve_playground.py")[0] == 404
    assert http(server, "/api/analyze", method="OPTIONS")[0] == 405


@pytest.mark.parametrize(
    ("headers", "host", "code"),
    [
        ([], [], "invalid_host"),
        ([], [("Host", "example.invalid:8080")], "invalid_host"),
        ([], [("Host", "127.0.0.1:8080"), ("Host", "127.0.0.1:8080")], "invalid_host"),
        ([], None, "invalid_origin"),
        ([("Origin", "http://example.invalid:8080")], None, "invalid_origin"),
        ([("Origin", "null")], None, "invalid_origin"),
        ([("Origin", "http://127.0.0.1:8080")] * 2, None, "invalid_origin"),
    ],
)
def test_only_the_exact_local_origin_can_start_analysis(server, headers, host, code):
    status, _, body = post(server, fields=headers, host=host)
    assert status == 403
    assert json.loads(body)["code"] == code


@pytest.mark.parametrize(
    ("fields", "data", "status", "code"),
    [
        ([("Content-Type", "text/plain")], b"{}", 415, "invalid_content_type"),
        ([("Content-Type", "application/json")], b"{}", 411, "length_required"),
        ([("Content-Length", "2")] * 2, b"{}", 400, "invalid_framing"),
        ([("Transfer-Encoding", "chunked")], b"{}", 400, "invalid_framing"),
        ([("Content-Encoding", "gzip"), ("Content-Length", "2")], b"{}", 400, "invalid_framing"),
        ([("Content-Length", "102401")], b"", 413, "request_too_large"),
        ([], b"{\xff}", 400, "invalid_json"),
        ([], b'{"text":"a","text":"b"}', 400, "invalid_json"),
        ([], b'{"text":NaN}', 400, "invalid_json"),
        ([], b'{"text":Infinity}', 400, "invalid_json"),
        ([], b'{"text":-Infinity}', 400, "invalid_json"),
        ([], b"[]", 400, "invalid_fields"),
    ],
)
def test_malformed_request_returns_static_errors(server, fields, data, status, code):
    headers = [("Origin", server.origin), *fields]
    if not any(name == "Content-Type" for name, _ in fields):
        headers.append(("Content-Type", "application/json"))
    if not fields:
        headers.append(("Content-Length", str(len(data))))
    actual, _, body = post(server, body=data, fields=headers)
    assert actual == status
    assert json.loads(body) == {"type": "error", "code": code}


def test_request_header_size_is_bounded(playground, server):
    status, _, body = http(
        server, "/api/config", fields=[("X-Synthetic", "a" * playground.MAX_HEADER_BYTES)]
    )
    assert status == 431
    assert json.loads(body)["code"] == "invalid_request"


def test_request_body_deadline_is_measured_from_the_headers(playground, monkeypatch, server):
    times = iter((0.0, 0.0, playground.REQUEST_SECONDS + 0.1))
    monkeypatch.setattr(playground, "monotonic", times.__next__)
    status, _, body = post(server)
    assert status == 408
    assert json.loads(body)["code"] == "request_timeout"


@pytest.mark.parametrize(
    ("params", "status", "code"),
    [
        ({"text": "\ud800"}, 400, "invalid_text"),
        ({"text": "  "}, 400, "invalid_text"),
        ({"text": "가" * 5_462}, 413, "text_too_large"),
        ({"model": "custom"}, 400, "invalid_model"),
        ({"show_raw": "true"}, 400, "invalid_fields"),
        ({"case_id": "missing"}, 400, "invalid_case"),
        ({"show_raw": True}, 400, "raw_not_allowed"),
        (
            {"case_id": "dev-operation", "text": SYNTHETIC + " ", "show_raw": True},
            400,
            "raw_not_allowed",
        ),
    ],
)
def test_invalid_analysis_fields_do_not_call_the_model(
    playground, monkeypatch, server, params, status, code
):
    requests = mock_ollama(playground, monkeypatch)
    actual, _, data = post(server, **params)
    assert actual == status
    assert json.loads(data)["code"] == code
    assert not requests


def test_ready_progress_actual_response_and_raw_opt_in(playground, monkeypatch, server, capsys):
    raw_name = "<script>synthetic marker</script>"
    output = {**EMPTY, "entities": [{"name": raw_name, "type": "department"}]}
    requests = mock_ollama(playground, monkeypatch, output)
    without_raw = parse_events(post(server, case_id="dev-operation"))[-1]
    assert without_raw["raw_enabled"] is False
    assert "raw" not in without_raw["trace"]["chunks"][0]
    assert raw_name not in json.dumps(without_raw)

    events = parse_events(post(server, case_id="dev-operation", show_raw=True))
    assert [item.get("stage", item["type"]) for item in events] == [
        "started",
        "llm",
        "validation",
        "result",
    ]
    assert 0 <= events[0]["elapsed_seconds"] <= events[2]["elapsed_seconds"]
    assert events[1]["call"] == events[2]["call"] == 1
    report = events[-1]
    assert report["raw_enabled"] is True
    assert report["trace"]["llm_calls"] == 1
    chunk = report["trace"]["chunks"][0]
    assert chunk["raw"]["entities"][0]["name"] == raw_name
    assert chunk["metadata"]["input_tokens"] == 125
    assert report["trace"]["rejections"]
    assert AnalysisResult.model_validate_json(report["result_json"]).input.text == SYNTHETIC
    assert requests == [(f"{OllamaSettings().model}:local", SYNTHETIC)] * 2
    logs = capsys.readouterr()
    assert not logs.out and not logs.err


def test_source_and_exact_normalized_integers_are_data(playground, monkeypatch, server):
    subject = "모의물결사업"
    amount = "999999999999999999억원"
    evidence = f"{subject}의 예산은 {amount}이다."
    output = {
        **EMPTY,
        "entities": [{"name": subject, "type": "project"}],
        "attributes": [
            {
                "subject": subject,
                "predicate": "budget",
                "value": amount,
                "evidence": evidence,
                "polarity": "positive",
                "certainty": "certain",
                "is_hypothetical": False,
            }
        ],
    }
    mock_ollama(playground, monkeypatch, output)
    text = f"<em>합성 문장.</em>\n\n{evidence}"
    report = parse_events(post(server, text=text))[-1]
    assert report["result"]["input"]["text"] == text
    assert report["result"]["status"] == "success"
    [claim] = report["result"]["statements"]
    expected = (10**18 - 1) * 100_000_000
    assert claim["object"]["value"] == expected
    assert AnalysisResult.model_validate_json(report["result_json"]).statements[0].object.value == (
        expected
    )
    assert report["trace"]["normalizations"][0]["normalized_value"] == expected
    assert report["display_values"]["statements"] == {claim["statement_id"]: str(expected)}
    assert report["display_values"]["rule_candidates"] == [str(expected)]
    assert report["display_values"]["normalizations"] == [str(expected)]


def test_analysis_progress_reflects_only_sequential_generation(playground, monkeypatch, server):
    requests = mock_ollama(playground, monkeypatch)
    text = server.cases["public-long"].text
    events = parse_events(post(server, text=text))
    report = events[-1]
    call_count = report["trace"]["llm_calls"]
    assert call_count >= 2
    assert call_count == len(requests)
    assert [(event["stage"], event["call"]) for event in events[1:-1]] == [
        (stage, call) for call in range(1, call_count + 1) for stage in ("llm", "validation")
    ]


def test_only_one_analysis_can_run_and_the_slot_is_reusable(playground, monkeypatch, server):
    entered = Event()
    release = Event()

    async def respond():
        entered.set()
        assert release.wait(3)
        return EMPTY

    requests = mock_ollama(playground, monkeypatch, respond)
    with ThreadPoolExecutor(max_workers=1) as executor:
        first = executor.submit(post, server)
        try:
            assert entered.wait(3)
            status, _, body = post(server)
            assert status == 409
            assert json.loads(body)["code"] == "analysis_busy"
        finally:
            release.set()
        assert parse_events(first.result(timeout=3))[-1]["type"] == "result"
    assert len(requests) == 1
    assert parse_events(post(server))[-1]["type"] == "result"
    assert len(requests) == 2


@pytest.mark.parametrize(
    ("text", "expected"), [("모형의 합성 문장이다.", "failed"), ("192.0.2.34 주소다.", "partial")]
)
def test_ollama_failure_preserves_real_analysis_status(
    playground, monkeypatch, server, text, expected
):
    mock_ollama(playground, monkeypatch, httpx.Response(503))
    events = parse_events(post(server, text=text))
    assert [event.get("stage", event["type"]) for event in events] == ["started", "llm", "result"]
    report = events[-1]
    assert report["result"]["status"] == expected
    assert report["result"]["issues"] == ["processing_error"]
    assert report["trace"]["chunks"][0]["error"] == "llm_processing_error"


def test_analysis_deadline_emits_sanitized_error_and_releases_lock(playground, monkeypatch, server):
    cancelled = Event()

    async def slow():
        try:
            await asyncio.sleep(10)
        finally:
            cancelled.set()

    mock_ollama(playground, monkeypatch, slow)
    monkeypatch.setattr(playground, "ANALYSIS_SECONDS", 0.05)
    events = parse_events(post(server))
    assert events[-1] == {"type": "error", "code": "analysis_timeout"}
    assert cancelled.is_set()
    assert not server.analysis_lock.locked()


def test_unexpected_error_is_sanitized(playground, monkeypatch, server, capsys):
    async def fail():
        raise RuntimeError("synthetic private marker")

    mock_ollama(playground, monkeypatch, fail)
    events = parse_events(post(server))
    assert events[-1] == {"type": "error", "code": "analysis_error"}
    assert "synthetic private marker" not in str(events)
    assert capsys.readouterr().err == ""
    assert not server.analysis_lock.locked()
