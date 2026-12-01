"""Exercise unmodified Proxy B over HTTP, then persist its six outcomes through the API.

The source is read from a pinned Git object, never merged or rewritten. All data is synthetic.
The fixture supplies the correlation metadata that the current proxy JSONL does not contain.
"""

import argparse
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path
from uuid import UUID

import httpx
from import_proxy_history import import_history
from seed_admin_demo import analysis_payload, record_id

from security_engine.storage.admin import AdminStore

PROXY_COMMIT = "bb9a48e48a06edacf7606a2f945e3c3553ddec0f"
CASES = (
    ("demo-allow", 200, "ALLOW", "demo-allow"),
    ("demo-mask", 200, "MASK", "[마스킹됨]"),
    ("demo-block", 403, "BLOCK", None),
    ("demo-timeout", 503, None, None),
    ("demo-invalid-decision", 503, None, None),
    ("demo-invalid-mask", 503, None, None),
)


def _wire(value: dict) -> dict:
    return json.loads(
        json.dumps(
            value,
            ensure_ascii=False,
            default=lambda item: item.isoformat() if isinstance(item, datetime) else str(item),
        )
    )


def _stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def _spawn(stack: ExitStack, command: list[str], cwd: Path, env: dict, log: Path):
    output = stack.enter_context(log.open("wb"))
    options = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
    process = subprocess.Popen(
        command, cwd=cwd, env=env, stdout=output, stderr=subprocess.STDOUT, **options
    )
    stack.callback(_stop, process)
    return process


def _wait_for_port(port: int, processes: list[subprocess.Popen]) -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if any(process.poll() is not None for process in processes):
            raise RuntimeError(
                "a fixture service exited during startup; inspect local fixture logs"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("fixture service startup timed out")


def _post(client: httpx.Client, route: str, payload: dict) -> None:
    response = client.post(route, json=_wire(payload))
    if response.status_code not in {200, 201}:
        raise RuntimeError(f"fixture registration failed at {route}: HTTP {response.status_code}")


def run(root: Path, proxy_python: Path, directory: Path, database_url: str) -> None:
    source = directory / "proxy_source"
    source.mkdir()
    for filename in ("contracts.py", "intercept.py", "mock_services.py"):
        content = subprocess.check_output(
            ["git", "show", f"{PROXY_COMMIT}:proxy/src/{filename}"], cwd=root
        )
        (source / filename).write_bytes(content)
    history = directory / "history.jsonl"
    token = secrets.token_urlsafe(32)
    store = AdminStore(database_url)
    store.create_schema()
    store.close()
    # A different endpoint and local database prevent interference with the user's demo.
    api_port = 18765
    for port in (api_port, 18000, 18001, 18080):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))
    (source / "admin_fixture.py").write_text(
        "import os\nfrom security_engine.api.admin import create_app\n"
        "app = create_app(os.environ['N2SF_ADMIN_DATABASE_URL'], "
        "os.environ['N2SF_ADMIN_INGEST_TOKEN'], demo=True)\n",
        encoding="utf-8",
    )
    env = {
        **os.environ,
        "N2SF_ADMIN_DATABASE_URL": database_url,
        "N2SF_ADMIN_INGEST_TOKEN": token,
        "ENGINE_DECISION_URL": "http://127.0.0.1:18001/decisions",
        "ENGINE_TIMEOUT_SECONDS": "1.5",
        "HISTORY_EVENTS_PATH": str(history),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    with ExitStack() as stack:
        processes = []
        for interpreter, app, port in (
            (sys.executable, "admin_fixture:app", api_port),
            (str(proxy_python), "mock_services:receiver", 18000),
            (str(proxy_python), "mock_services:engine", 18001),
        ):
            command = [
                interpreter,
                "-m",
                "uvicorn",
                app,
                "--app-dir",
                str(source),
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--no-access-log",
            ]
            processes.append(_spawn(stack, command, root, env, directory / f"service-{port}.log"))
            _wait_for_port(port, processes)
        mitmdump = proxy_python.parent / ("mitmdump.exe" if os.name == "nt" else "mitmdump")
        command = [
            str(mitmdump),
            "--mode",
            "regular",
            "--listen-host",
            "127.0.0.1",
            "--listen-port",
            "18080",
            "--set",
            "connection_strategy=lazy",
            "--set",
            f"confdir={directory / 'proxy-config'}",
            "-s",
            str(source / "intercept.py"),
        ]
        processes.append(_spawn(stack, command, root, env, directory / "proxy.log"))
        _wait_for_port(18080, processes)
        with httpx.Client(proxy="http://127.0.0.1:18080", trust_env=False, timeout=10) as client:
            for prompt, expected_status, _action, received in CASES:
                response = client.post(
                    "http://127.0.0.1:18000/chat",
                    json={"prompt": prompt, "conversation_id": "synthetic-audit-check"},
                )
                if response.status_code != expected_status:
                    raise RuntimeError("proxy HTTP status did not match the fixture")
                if received is not None and response.json().get("received") != received:
                    raise RuntimeError("receiver did not get the expected original or masked text")
                print(f"Proxy fixture {prompt}: HTTP {expected_status}", flush=True)
        # Outcome writes occur in response hooks; wait for their bounded completion.
        for _ in range(50):
            lines = history.read_text(encoding="utf-8").splitlines() if history.exists() else []
            if len(lines) == len(CASES):
                break
            time.sleep(0.1)
        events = [json.loads(line) for line in lines]
        if len(events) != len(CASES):
            raise RuntimeError("proxy did not produce all six outcomes")
        bindings = {}
        with httpx.Client(
            base_url=f"http://127.0.0.1:{api_port}",
            trust_env=False,
            headers={"X-Ingest-Token": token},
            timeout=10,
        ) as api:
            for case, event in zip(CASES, events, strict=True):
                prompt, _status, action, received = case
                request_id = str(UUID(event["request_id"]))
                scope = {
                    "organization_id": "http-fixture-organization",
                    "principal_id": "http-fixture-user",
                    "session_id": request_id,
                    "recipient_scope_id": "http-fixture-receiver",
                }
                when = datetime.fromisoformat(event["timestamp"])
                original = analysis_payload(request_id, prompt, scope, event["destination"], when)
                original["result"]["input"]["context"]["request_id"] = request_id
                _post(api, "/internal/analyses", original)
                final = original
                if action == "MASK":
                    final = analysis_payload(
                        request_id, received, scope, event["destination"], when, variant="masked"
                    )
                    final["result"]["input"]["context"]["request_id"] = request_id
                    _post(api, "/internal/analyses", final)
                analysis_id = final["result"]["metadata"]["analysis_id"]
                decision_id = record_id(f"{request_id}/http-decision") if action else None
                if decision_id:
                    _post(
                        api,
                        "/internal/decisions",
                        {
                            "decision_id": decision_id,
                            "request_id": request_id,
                            "analysis_id": analysis_id,
                            "action": action,
                            "reason_code": event["reason_code"],
                            "policy_version": "http-fixture-v1",
                            "created_at": when,
                        },
                    )
                bindings[request_id] = {
                    "attempt_id": str(record_id(f"{request_id}/http-attempt")),
                    "decision_id": str(decision_id) if decision_id else None,
                    "payload_analysis_id": str(analysis_id) if received else None,
                    "payload_text_hash": hashlib.sha256(received.encode()).hexdigest()
                    if received
                    else None,
                    "actual_recipient_scope_id": scope["recipient_scope_id"] if received else None,
                    # This local fixture independently inspected the exact receiver response above.
                    "verified_delivery": received is not None,
                }
            if (
                import_history(api, history, bindings) != 6
                or import_history(api, history, bindings) != 6
            ):
                raise RuntimeError("outcome importer did not process the fixture")
            for case, event in zip(CASES, events, strict=True):
                detail = api.get(f"/api/requests/{UUID(event['request_id'])}").json()
                if len(detail["transmission_events"]) != 1:
                    raise RuntimeError("duplicate imports created duplicate events")
                expected_confirmed = 1 if case[3] is not None else 0
                if detail["exposure"]["confirmed"] != expected_confirmed:
                    raise RuntimeError("exposure classification did not match actual delivery")
                if case[2] == "MASK":
                    scope = detail["request"]
                    exposure = api.get(
                        "/internal/exposure-state",
                        params={
                            key: scope[key]
                            for key in (
                                "organization_id",
                                "principal_id",
                                "session_id",
                                "recipient_scope_id",
                            )
                        },
                    ).json()
                    serialized = json.dumps(exposure, ensure_ascii=False)
                    if "demo-mask" in serialized or "[마스킹됨]" not in serialized:
                        raise RuntimeError(
                            "masked exposure must contain only the transmitted variant"
                        )
    print(
        "PASS: real proxy HTTP 6 cases, receiver original/masked bodies, "
        "API persistence, replay deduplication, masked-only exposure."
    )


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy-python", type=Path, required=True)
    args = parser.parse_args()
    directory = root / ".runtime" / f"proxy-admin-check-{secrets.token_hex(6)}"
    directory.mkdir(parents=True)
    database_url = (
        os.environ.get("N2SF_TEST_DATABASE_URL")
        or f"sqlite:///{(directory / 'audit.sqlite3').as_posix()}"
    )
    run(root, args.proxy_python.resolve(), directory, database_url)


if __name__ == "__main__":
    main()
