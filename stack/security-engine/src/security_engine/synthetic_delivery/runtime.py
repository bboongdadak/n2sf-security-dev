"""Host the actual loopback services in a fresh, private local run directory."""

import json
import os
import socket
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from secrets import token_hex
from subprocess import PIPE, Popen, TimeoutExpired
from threading import Thread
from time import monotonic, sleep

import uvicorn
from fastapi import Request
from fastapi.responses import JSONResponse

from security_engine.api.admin import create_app as create_admin_app
from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import OllamaClient, OllamaSettings
from security_engine.core.models import InputData
from security_engine.engines.classification import ClassificationPolicy
from security_engine.storage.admin import AdminStore

from .config import ClosedPolicy
from .protocol import HOST, RECEIVER_PORT
from .review import add_review_routes
from .service import AnalyzeInput, SyntheticDelivery
from .structured import StructuredOllamaClient
from .team_review import render_team_demo

ENGINE = Path(__file__).resolve().parents[3]
REPO = ENGINE.parent


def local_analysis(settings: OllamaSettings, *, structured_ip: bool = False) -> AnalyzeInput:
    client_type = StructuredOllamaClient if structured_ip else OllamaClient

    async def analyze(source: InputData):
        async with client_type(settings) as client:
            return await InformationAnalyzer(client).analyze(source)

    return analyze


@dataclass(frozen=True)
class Services:
    decision_port: int
    admin_port: int
    proxy_port: int
    directory: Path
    delivery: SyntheticDelivery = field(repr=False)
    proxy_active: Callable[[], bool] = field(repr=False)
    proxy_pid: int | None = None


def _listen(port: int) -> socket.socket:
    sock = socket.socket()
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((HOST, port))
        return sock
    except BaseException:
        sock.close()
        raise


def _wait_until(ready, active) -> None:
    deadline = monotonic() + 10
    while not ready():
        if not active() or monotonic() >= deadline:
            raise RuntimeError("synthetic_service_start_failed")
        sleep(0.025)


@contextmanager
def _serve(app, sock: socket.socket, *, tls: tuple[Path, Path] | None = None) -> Iterator[None]:
    certificate, key = (None, None) if tls is None else tuple(map(str, tls))
    config = uvicorn.Config(
        app,
        host=HOST,
        port=sock.getsockname()[1],
        access_log=False,
        log_level="critical",
        proxy_headers=False,
        interface="asgi3",
        timeout_graceful_shutdown=3,
        ssl_certfile=certificate,
        ssl_keyfile=key,
    )
    server = uvicorn.Server(config)
    thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        _wait_until(lambda: server.started, thread.is_alive)
        yield
    finally:
        server.should_exit = True
        thread.join(timeout=5)


@contextmanager
def _proxy(
    mitmdump: Path,
    directory: Path,
    proxy_port: int,
    decision_port: int,
    credentials: list[tuple[str, str]],
) -> Iterator[tuple[int, Callable[[], bool], int]]:
    # Reuse the interpreter from the supplied mitmdump installation.
    python = mitmdump.absolute().with_name("python")
    if not mitmdump.is_file() or not python.is_file():
        raise ValueError("mitmdump_and_sibling_python_required")
    ready = directory / "proxy.ready"
    with (
        (directory / "mitmproxy.log").open("wb") as log,
        Popen(
            [
                str(python),
                str(ENGINE / "scripts" / "run_synthetic_delivery_proxy.py"),
                "--port",
                str(proxy_port),
                "--decision-port",
                str(decision_port),
                "--ready",
                str(ready),
                "--log",
                str(directory / "proxy-events.jsonl"),
            ],
            stdin=PIPE,
            stdout=log,
            stderr=log,
            cwd=directory,
            env={"PYTHONPATH": os.pathsep.join((str(ENGINE / "src"), str(REPO / "proxy" / "src")))},
        ) as process,
    ):
        try:
            process.stdin.write(json.dumps(credentials).encode("ascii"))
            process.stdin.close()
            _wait_until(
                lambda: ready.is_file() and ready.stat().st_size > 0, lambda: process.poll() is None
            )
            yield (
                int(ready.read_text(encoding="ascii")),
                lambda: process.poll() is None,
                process.pid,
            )
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except TimeoutExpired:
                    process.kill()
                    process.wait()


def render_synthetic_detail(detail: dict) -> dict:
    """Keep raw restricted originals in the private store, outside the review APIs."""
    if not any(
        record.get("original_grade") in ("C", "S") for record in detail.get("decisions", ())
    ):
        return detail
    return {
        **detail,
        "analyses": [view for view in detail.get("analyses", ()) if view["variant"] == "masked"],
    }


@contextmanager
def run_services(
    *,
    directory: Path,
    mitmdump: Path,
    policy: ClosedPolicy,
    classification: ClassificationPolicy,
    analyze: AnalyzeInput,
    proxy_port: int,
    decision_port: int,
    admin_port: int,
    dashboard_dir: Path | None = None,
    team_review: bool = False,
) -> Iterator[Services]:
    directory = directory.resolve()
    directory.mkdir(mode=0o700)
    database = f"sqlite:///{directory / 'audit.sqlite3'}"
    with ExitStack() as stack:
        receiver_socket = stack.enter_context(_listen(RECEIVER_PORT))
        decision_socket = stack.enter_context(_listen(decision_port))
        admin_socket = stack.enter_context(_listen(admin_port))
        decision_port = decision_socket.getsockname()[1]
        admin_port = admin_socket.getsockname()[1]

        store = AdminStore(database, create_schema=True, classification_policy=classification)
        stack.callback(store.close)
        service = {registration.name: token_hex(32) for registration in policy.registrations}
        caller = {registration.name: token_hex(32) for registration in policy.registrations}
        # Explicit opt-in: existing validated rule-only mode is unchanged.
        semantic_factory = None
        if os.environ.get("N2SF_TRACK_B_HYBRID") == "1":
            settings = OllamaSettings.from_env()
            semantic_factory = lambda: OllamaClient(settings)
        delivery = SyntheticDelivery(
            store, policy, classification, service, analyze, decision_port=decision_port,
            semantic_client_factory=semantic_factory,
        )

        def project_team_detail(detail: dict) -> dict:
            return render_team_demo(detail, delivery)

        admin = create_admin_app(
            database,
            token_hex(32),
            classification_policy=classification,
            dashboard_dir=dashboard_dir or (REPO / "dashboard" / "dist"),
            render_detail=project_team_detail if team_review else render_synthetic_detail,
        )
        stack.callback(admin.state.store.close)
        if team_review:
            readable_paths = {"/", "/health", "/api/overview", "/api/console/requests"}
            api_prefix = "/api/console/requests/"
        else:
            if dashboard_dir is not None:
                add_review_routes(admin, policy, classification)
            api_prefix = "/api/demo/summary/" if dashboard_dir is not None else "/api/"
            readable_paths = {"/", "/health", "/api/demo/summary"}

        @admin.middleware("http")
        async def read_only(request: Request, call_next):
            if (
                request.method != "GET"
                or request.client is None
                or request.client.host != HOST
                or request.headers.getlist("host") != [f"{HOST}:{admin_port}"]
                or (
                    request.url.path not in readable_paths
                    and not request.url.path.startswith((api_prefix, "/assets/"))
                )
            ):
                return JSONResponse({"detail": "synthetic_admin_read_only"}, status_code=403)
            return await call_next(request)

        stack.enter_context(_serve(delivery.receiver, receiver_socket))
        stack.enter_context(_serve(delivery.decision, decision_socket))
        stack.enter_context(_serve(admin, admin_socket))
        proxy_port, proxy_active, proxy_pid = stack.enter_context(
            _proxy(
                mitmdump,
                directory,
                proxy_port,
                decision_port,
                [(caller[name], secret) for name, secret in service.items()],
            )
        )
        # Only the local caller key is needed by a second terminal. Never archive this file.
        for name, secret in caller.items():
            path = directory / f"{name}.caller-key"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as output:
                output.write(secret)
            stack.callback(path.unlink, missing_ok=True)
        (directory / "ports.json").write_text(
            json.dumps({"proxy": proxy_port, "decision": decision_port, "admin": admin_port}),
            encoding="ascii",
        )
        yield Services(
            decision_port, admin_port, proxy_port, directory, delivery, proxy_active, proxy_pid
        )
