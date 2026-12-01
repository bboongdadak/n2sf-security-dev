"""Exercise direct input and the internal synthetic comparison against local Ollama."""

import importlib
import json
import os
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread

import pytest

from security_engine.core.models import AnalysisResult

pytestmark = pytest.mark.skipif(
    os.environ.get("N2SF_RUN_PLAYGROUND_INTEGRATION") != "1",
    reason="Enable N2SF_RUN_PLAYGROUND_INTEGRATION=1 with both models installed in local Ollama",
)


@pytest.fixture
def server(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    playground = importlib.import_module("serve_playground")
    with playground.PlaygroundServer(0) as http_server:
        worker = Thread(target=http_server.serve_forever, kwargs={"poll_interval": 0.05})
        worker.start()
        try:
            yield http_server
        finally:
            http_server.shutdown()
            worker.join()


@pytest.mark.parametrize(
    ("model", "raw_enabled"),
    [("qwen3:4b-instruct-2507-q4_K_M", True), ("qwen3:1.7b-q4_K_M", False)],
)
def test_synthetic_playground_request_uses_real_local_ollama(server, model, raw_enabled):
    assert server.server_address == ("127.0.0.1", server.server_port)
    client = HTTPConnection(*server.server_address, timeout=190)
    try:
        client.request("GET", "/api/config")
        response = client.getresponse()
        assert response.status == 200
        config = json.loads(response.read())
        case = next(case for case in config["cases"] if case["id"] == "dev-operation")
        payload = {"model": model, "text": case["text"]}
        if raw_enabled:
            payload.update(case_id=case["id"], show_raw=True)
        client.request(
            "POST",
            "/api/analyze",
            body=json.dumps(payload),
            headers={"Origin": server.origin, "Content-Type": "application/json"},
        )
        response = client.getresponse()
        assert response.status == 200
        assert response.getheader("Content-Type") == "application/x-ndjson; charset=utf-8"
        assert json.loads(response.readline())["stage"] == "started"
        generation = json.loads(response.readline())
        assert generation["stage"] == "llm" and generation["call"] == 1
        assert json.loads(response.readline())["stage"] == "validation"
        report = json.loads(response.readline())
        assert response.readline() == b""
    finally:
        client.close()

    assert report["type"] == "result"
    assert report["model"] == model
    assert report["raw_enabled"] is raw_enabled
    assert report["trace"]["llm_calls"] == 1
    chunk = report["trace"]["chunks"][0]
    assert chunk["error"] is None
    assert chunk["metadata"]["model"] == model
    assert 0 < chunk["metadata"]["input_tokens"] <= 4096 - 512
    assert 0 < chunk["metadata"]["output_tokens"] <= 512
    assert ("raw" in chunk) is raw_enabled
    if raw_enabled:
        assert chunk["raw"] is not None
    result = AnalysisResult.model_validate_json(report["result_json"])
    assert result.input.text == case["text"]
    assert result.model_dump(mode="json") == report["result"]
