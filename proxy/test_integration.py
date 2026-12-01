"""Run the local proxy integration cases with the project's virtual environment."""

import json
import os
import re
import signal
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple

import httpx


PROXY_DIR = Path(__file__).resolve().parent
ROOT = PROXY_DIR.parent
SOURCE_DIR = PROXY_DIR / "src"
HOST = "127.0.0.1"
RECEIVER_PORT = 18000
ENGINE_PORT = 18001
PROXY_PORT = 18080
CHAT_URL = f"http://{HOST}:{RECEIVER_PORT}/chat"
PROXY_URL = f"http://{HOST}:{PROXY_PORT}"
STARTUP_TIMEOUT = 20


class Case(NamedTuple):
    prompt: str
    status: int
    decision: str | None
    reason: str
    received: str | None = None


CASES = (
    Case("demo-allow", 200, "ALLOW", "demo_allow", "demo-allow"),
    Case("demo-mask", 200, "MASK", "demo_mask", "[마스킹됨]"),
    Case("demo-block", 403, "BLOCK", "demo_block"),
    Case("demo-hold", 403, "HOLD", "mask_attempt_limit_reached"),
    Case("demo-timeout", 503, None, "engine_timeout"),
    Case("demo-invalid-decision", 503, None, "engine_unavailable"),
    Case("demo-invalid-mask", 503, None, "engine_unavailable"),
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def uvicorn_command(app: str, port: int) -> list[str]:
    return [
        sys.executable, "-m", "uvicorn", f"mock_services:{app}",
        "--app-dir", str(SOURCE_DIR),
        "--host", HOST, "--port", str(port), "--workers", "1",
        "--access-log", "--log-level", "info", "--no-use-colors",
        "--timeout-graceful-shutdown", "2",
    ]


def stop(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def wait_until_ready(services: list[tuple[subprocess.Popen, Path, str]]) -> None:
    deadline = time.monotonic() + STARTUP_TIMEOUT
    while time.monotonic() < deadline:
        ready = True
        for process, log, marker in services:
            code = process.poll()
            require(code is None, f"{log.stem} exited during startup (exit {code}).")
            if marker not in log.read_text(encoding="utf-8", errors="replace"):
                ready = False
        if ready:
            return
        time.sleep(0.1)
    raise RuntimeError(f"Services did not become ready within {STARTUP_TIMEOUT} seconds.")


def send_requests() -> list[str | None]:
    request_ids = []
    with httpx.Client(proxy=PROXY_URL, trust_env=False, timeout=10) as client:
        for case in CASES:
            response = client.post(
                CHAT_URL, json={"prompt": case.prompt, "conversation_id": "demo-1"}
            )
            require(
                response.status_code == case.status,
                f"{case.prompt}: expected HTTP {case.status}, got "
                f"{response.status_code} ({response.text}).",
            )
            body = response.json()
            require(isinstance(body, dict), f"{case.prompt}: expected a JSON object.")
            if case.received is not None:
                require(
                    response.headers.get("X-Demo-Receiver") == "1",
                    f"{case.prompt}: missing receiver header.",
                )
                require(
                    body.get("received") == case.received,
                    f"{case.prompt}: unexpected receiver body {body!r}.",
                )
                request_ids.append(None)
            else:
                request_id = body.get("request_id")
                require(
                    isinstance(request_id, str) and bool(request_id),
                    f"{case.prompt}: missing response request ID.",
                )
                require(
                    body.get("reason_code") == case.reason,
                    f"{case.prompt}: unexpected error body {body!r}.",
                )
                request_ids.append(request_id)
            print(f"{case.prompt}: HTTP {response.status_code}", flush=True)
    return request_ids


def check_history(history: Path, response_ids: list[str | None]) -> None:
    events = [json.loads(line) for line in history.read_text(encoding="utf-8").splitlines()]
    require(len(events) == len(CASES), f"Expected {len(CASES)} JSONL entries, got {len(events)}.")

    request_ids = set()
    # Requests run serially, so the response order also identifies the ALLOW and MASK entries.
    for case, response_id, event in zip(CASES, response_ids, events, strict=True):
        require(isinstance(event, dict), f"{case.prompt}: expected a JSONL object.")
        request_id = event.get("request_id")
        require(isinstance(request_id, str) and bool(request_id), f"{case.prompt}: missing JSONL request ID.")
        require(request_id not in request_ids, f"{case.prompt}: duplicate JSONL request ID {request_id}.")
        request_ids.add(request_id)
        if response_id is not None:
            require(request_id == response_id, f"{case.prompt}: response and JSONL request IDs differ.")

        forwarded = case.received is not None
        expected = {
            "decision": case.decision,
            "reason_code": case.reason,
            "outcome": "UPSTREAM_RESPONDED" if forwarded else "NOT_FORWARDED",
        }
        if forwarded:
            expected["upstream_status"] = case.status
        for key, value in expected.items():
            require(
                key in event and event[key] == value,
                f"{case.prompt}: expected {key}={value!r}, got {event!r}.",
            )


def run(directory: Path) -> None:
    history = directory / "history_events.jsonl"
    receiver_log = directory / "receiver.log"
    env = {
        **os.environ,
        "ENGINE_DECISION_URL": f"http://{HOST}:{ENGINE_PORT}/decisions",
        "ENGINE_TIMEOUT_SECONDS": "1.5",
        "HISTORY_EVENTS_PATH": str(history),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
    }
    commands = [
        (
            uvicorn_command(app, port), directory / f"{app}.log",
            f"Uvicorn running on http://{HOST}:{port}",
        )
        for app, port in (("receiver", RECEIVER_PORT), ("engine", ENGINE_PORT))
    ]
    proxy_command = [
        str(ROOT / ".venv/bin/mitmdump"), "--mode", "regular",
        "--listen-host", HOST, "--listen-port", str(PROXY_PORT),
        "--set", f"confdir={directory / 'proxy-conf'}",
        "--set", "connection_strategy=lazy", "-s", str(SOURCE_DIR / "intercept.py"),
    ]
    commands.append((proxy_command, directory / "proxy.log", f"HTTP(S) proxy listening at {HOST}:{PROXY_PORT}."))

    with ExitStack() as processes:
        services = []
        for command, log, marker in commands:
            with log.open("wb") as output:
                process = subprocess.Popen(
                    command, cwd=ROOT, env=env, stdout=output, stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
                processes.callback(stop, process)
            services.append((process, log, marker))
        wait_until_ready(services)
        response_ids = send_requests()

    received_statuses = re.findall(
        r'"POST /chat(?:\?[^ ]*)? HTTP/[^" ]+" (\d{3})\b',
        receiver_log.read_text(encoding="utf-8", errors="replace"),
    )
    require(
        received_statuses == ["200", "200"],
        f"Expected two successful receiver POST /chat logs, got {received_statuses}.",
    )
    check_history(history, response_ids)
    print(
        f"PASS: {len(CASES)} proxy responses, 2 receiver POST /chat entries, "
        f"{len(CASES)} matching JSONL entries."
    )


def interrupt(signum: int, _frame: object) -> None:
    raise KeyboardInterrupt(signal.Signals(signum).name)


def main() -> int:
    signal.signal(signal.SIGTERM, interrupt)
    with TemporaryDirectory(prefix="n2sf-integration-") as directory:
        path = Path(directory).resolve()
        try:
            run(path)
        except (OSError, ValueError, RuntimeError, httpx.HTTPError, KeyboardInterrupt) as exc:
            print(f"FAIL: {exc or 'interrupted'}", file=sys.stderr)
            for log in sorted(path.glob("*.log")):
                tail = log.read_text(encoding="utf-8", errors="replace").splitlines()[-20:]
                print(f"--- {log.name} ---", *tail, sep="\n", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
