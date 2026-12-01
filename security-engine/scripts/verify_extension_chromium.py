"""Run the unpacked MV3 extension's network flow in a disposable headless Chromium profile."""

import argparse
import base64
import hashlib
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread
from time import sleep
from unittest.mock import patch
from uuid import UUID

import uvicorn
from serve_browser_decision_fixture import fixture_decision, record_fixture_decision

from schemas.decisions import DecisionRequest, DecisionResponse
from security_engine.api.admin import create_app
from security_engine.api.extension_demo import LocalServer, open_gateway
from security_engine.storage.admin import AdminStore

PROVIDERS = ("chatgpt.com", "claude.ai", "gemini.google.com")


@contextmanager
def test_dashboard(root, temp):
    if not (root / "dashboard/dist/index.html").is_file():
        raise RuntimeError("Build the dashboard first with pnpm build in dashboard/")
    app = create_app(
        f"sqlite:///{(temp / 'audit.db').as_posix()}",
        secrets.token_urlsafe(32),
        dashboard_dir=root / "dashboard/dist",
    )
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, log_level="error", access_log=False))
        thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{port}"
        finally:
            server.should_exit = True
            thread.join(5)
            app.state.store.close()


def fixture_tls(server, temp):
    """Use one throwaway certificate for a reserved test name in this profile only."""
    cert, key = temp / "fixture.pem", temp / "fixture.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=n2sf-fixture.invalid",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    public_key = subprocess.check_output(
        ["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"]
    )
    return base64.b64encode(hashlib.sha256(public_key).digest()).decode("ascii")


def run(binary: str, root: Path, temp: Path):
    done = Event()
    statuses = []
    seen = {host: [] for host in PROVIDERS}
    inspected = {host: [] for host in PROVIDERS}
    request_ids = []

    class DecisionFixture(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/decisions":
                self.send_error(404)
                return
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size < 4096:
                self.send_error(400)
                return
            request = DecisionRequest.model_validate_json(self.rfile.read(size))
            host = request.destination.removeprefix("https://")
            if host not in PROVIDERS or request.destination != f"https://{host}":
                self.send_error(400)
                return
            request_ids.append(UUID(request.request_id))
            inspected[host].append(request.prompt)
            if request.prompt == "편집 중인 회의 안건":
                # The user changes their draft before the reply arrives.
                decision = DecisionResponse(
                    action="MASK",
                    reason_code="fixture_masked",
                    masked_prompt="편집 중인 [마스킹됨]",
                )
                sleep(0.5)
            else:
                decision = fixture_decision(request)
            record_fixture_decision(store, request, decision)
            if request.prompt == "공유 코드 DEMO-5678":
                # Even a committed verdict doesn't prove that the browser received it.
                done.wait(35)
            body = decision.model_dump_json(exclude_none=True).encode()
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass  # The timeout case deliberately closes the connection.

        def log_message(self, *_args):
            pass

    class ProviderFixture(BaseHTTPRequestHandler):
        """Local HTTPS app for the synthetic site pages and their sends."""

        def do_GET(self):
            pages = {
                "/fixture": ("provider.html", "text/html"),
                "/exercise.js": ("exercise-provider.js", "text/javascript"),
            }
            if self.headers.get("Host") not in PROVIDERS or self.path not in pages:
                self.send_error(404)
                return
            filename, mime = pages[self.path]
            body = (fixtures / filename).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            host = self.headers.get("Host")
            if host not in PROVIDERS or self.path != "/send":
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length <= 512:
                self.send_error(400)
                return
            seen[host].append(self.rfile.read(length).decode("utf-8"))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_args):
            pass

    class Reporter(BaseHTTPRequestHandler):
        def do_POST(self):
            statuses.append(self.path)
            self.send_response(204)
            self.end_headers()
            if self.path.startswith("/result/"):
                done.set()

        def log_message(self, *_args):
            pass

    ext = temp / "extension"
    shutil.copytree(root / "extension", ext, ignore=shutil.ignore_patterns("demo", "tests"))
    assets = temp / "demo"
    shutil.copytree(root / "extension/demo", assets)
    fixtures = root / "security-engine/tests/fixtures/chrome_demo"
    with (assets / "app.js").open("ab") as stream:
        stream.write(b"\n;" + (fixtures / "run-messages.js").read_bytes())
    popup = ext / "src/popup.html"
    markup = popup.read_text(encoding="utf-8")
    popup.write_text(
        markup.replace("</head>", '<script src="check-popup.js" type="module"></script></head>'),
        encoding="utf-8",
    )
    # Start the test popup only after Chromium has installed the unpacked copy.
    with (ext / "src/worker.js").open("a", encoding="utf-8") as stream:
        stream.write(
            "\nchrome.runtime.onInstalled.addListener(() => "
            "chrome.tabs.create({url:chrome.runtime.getURL('src/popup.html')}));\n"
        )
    store = AdminStore(f"sqlite:///{(temp / 'audit.db').as_posix()}", create_schema=True)
    try:
        with (
            ThreadingHTTPServer(("127.0.0.1", 0), Reporter) as reporter,
            ThreadingHTTPServer(("127.0.0.1", 0), ProviderFixture) as provider,
            ThreadingHTTPServer(("127.0.0.1", 0), DecisionFixture) as decisions,
            # Permit back-to-back test runs after completed connections enter TIME_WAIT.
            patch.object(LocalServer, "allow_reuse_address", os.name != "nt"),
            open_gateway(store, assets, proxy_port=0, receiver_port=0) as gw,
            test_dashboard(root, temp) as dashboard,
        ):
            fingerprint = fixture_tls(provider, temp)
            # Resolve only these HTTPS fixtures and loopback. The real domains cannot be reached.
            rules = [f"MAP {host}:443 127.0.0.1:{provider.server_port}" for host in PROVIDERS]
            rules.extend(["MAP * ~NOTFOUND", "EXCLUDE localhost", "EXCLUDE 127.0.0.1"])
            # Only the temporary test copy can drive trusted input on its own local fixture tabs.
            manifest_path = ext / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["permissions"].append("debugger")
            manifest["host_permissions"].extend(f"https://{host}/*" for host in PROVIDERS)
            original = "http://127.0.0.1:8765"
            manifest_path.write_text(
                json.dumps(manifest).replace(original, dashboard), encoding="utf-8"
            )
            for name in ("routing.mjs", "dashboard-link.js"):
                path = ext / "src" / name
                path.write_text(
                    path.read_text(encoding="utf-8")
                    .replace(original, dashboard)
                    .replace("127.0.0.1:18080", f"127.0.0.1:{gw.server_port}"),
                    encoding="utf-8",
                )
            client = ext / "src/decision-client.mjs"
            production_url = "http://127.0.0.1:18001/decisions"
            source = client.read_text(encoding="utf-8")
            if production_url not in source:
                raise RuntimeError("Could not isolate the decision endpoint")
            client.write_text(
                source.replace(
                    production_url, f"http://127.0.0.1:{decisions.server_port}/decisions"
                ),
                encoding="utf-8",
            )
            script = (fixtures / "check-popup.js").read_text(encoding="utf-8")
            endpoint = f"http://127.0.0.1:{reporter.server_port}"
            (ext / "src/check-popup.js").write_text(
                script.replace("COLLECTOR", endpoint).replace("AUDITURL", dashboard),
                encoding="utf-8",
            )
            services = [reporter, provider, gw, decisions]
            for service in services:
                Thread(target=service.serve_forever, daemon=True).start()
            command = [
                binary,
                "--headless=new",
                "--disable-background-networking",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-sync",
                "--disable-gpu",
                "--disable-background-timer-throttling",
                "--disable-quic",
                "--host-resolver-rules=" + ", ".join(rules),
                "--ignore-certificate-errors-spki-list=" + fingerprint,
                f"--user-data-dir={temp / 'profile'}",
                f"--disable-extensions-except={ext}",
                f"--load-extension={ext}",
                "about:blank",
            ]
            with subprocess.Popen(command, stdout=subprocess.DEVNULL) as browser:
                try:
                    if not done.wait(110) or statuses[-1] != "/result/passed":
                        raise RuntimeError(
                            f"Chromium extension check failed: {statuses or ['no callback']}"
                        )
                    counts = store.overview()
                    for host, received in seen.items():
                        suffix = "" if host == "gemini.google.com" else " 확인"
                        masked = "회의 코드 [마스킹됨]"
                        raw = "회의 코드 BLUE-1234"
                        allowed = ["공개 자료를 요약해 줘", masked + suffix, masked, masked]
                        if host == "chatgpt.com":
                            allowed.append(raw)  # Sent only after protection was disabled.
                        if received != allowed:
                            raise RuntimeError(f"Unexpected synthetic receiver result for {host}")
                        decisions_expected = [
                            "훈련용 -----BEGIN PRIVATE KEY-----",
                            "공개 자료를 요약해 줘",
                            raw + suffix,
                            "비공개 회의록 전송",
                            "신규 미분류 문장",
                        ]
                        if host == "chatgpt.com":
                            decisions_expected.extend(
                                ["편집 중인 회의 안건", "공유 코드 DEMO-5678"]
                            )
                        # Normal and delayed edits, followed by five interrupted/rejected edits.
                        decisions_expected.extend([raw] * 7)
                        if inspected[host] != decisions_expected:
                            raise RuntimeError(
                                f"Unexpected or duplicate decision request for {host}"
                            )
                    if len(request_ids) != len(set(request_ids)):
                        raise RuntimeError("Server decisions reused a request ID")
                    # The three unsupported attachments generated no server decision.
                    expected_browser_rows = len(set(request_ids)) + len(PROVIDERS)
                    if (
                        counts["total_requests"] != 4 + expected_browser_rows
                        or counts["transmissions"]["BROWSER_ONLY"] != expected_browser_rows
                        or counts["transmissions"]["NOT_FORWARDED"] != 2
                        or counts["transmissions"]["UPSTREAM_RESPONDED"] != 2
                    ):
                        raise RuntimeError("unexpected audit or receiver totals")
                    for host in PROVIDERS:
                        rows = store.list_requests(q=host, outcome="BROWSER_ONLY")["items"]
                        for reason, expected_count in (
                            ("unsupported_input", 1),
                            ("server_allowed", 1),
                            ("server_masked", 3),
                            ("server_blocked", 2),
                            ("server_unavailable", int(host == "chatgpt.com")),
                        ):
                            actual = sum(row["browser_reason"] == reason for row in rows)
                            if actual != expected_count:
                                raise RuntimeError(
                                    f"{host} {reason}: expected {expected_count}, got {actual}"
                                )
                        # A failed edit or cancelled approval can be observed before or
                        # after the replacement begins. Both paths must log once and never send.
                        held = sum(
                            row["browser_reason"]
                            in {
                                "server_held",
                                "mask_unconfirmed",
                                "draft_changed",
                                "composer_interrupted",
                            }
                            for row in rows
                        )
                        if held != 6 + int(host == "chatgpt.com"):
                            raise RuntimeError(
                                f"Unexpected number of held drafts for {host}: {held}"
                            )
                        if len(rows) != 13 + (2 if host == "chatgpt.com" else 0):
                            raise RuntimeError(f"Unexpected browser observations for {host}")
                        for row in rows:
                            detail = store.detail(row["request_id"])
                            observations = detail["browser_observations"]
                            if len(observations) != 1:
                                raise RuntimeError("One send gesture must have one browser outcome")
                            observed = observations[0]
                            server = detail["server_decision"]
                            if observed["reason"] == "unsupported_input":
                                if server or observed["decision_request_id"] is not None:
                                    raise RuntimeError(
                                        "An unsent inspection gained a server decision"
                                    )
                                continue
                            if (
                                not server
                                or server["request_id"] != observed["decision_request_id"]
                                or row["request_id"] != server["request_id"]
                                or observed["observation_id"] == row["request_id"]
                                or observed["provider"] != host
                                or UUID(server["request_id"]) not in request_ids
                            ):
                                raise RuntimeError(f"Unpaired browser and server stages for {host}")
                        if host == "chatgpt.com" and not any(
                            row["action"] == "MASK"
                            and row["browser_action"] == "HOLD"
                            and row["browser_reason"] == "draft_changed"
                            for row in rows
                        ):
                            raise RuntimeError("The edited draft lost its original MASK decision")
                    print(
                        "PASS: one dashboard request per gesture with server and extension evidence"
                    )
                    print("PASS: one masked receipt per accepted edit, zero for unconfirmed edits")
                    print("PASS: inline block reasons, native masked bubbles, chat-switch cleanup")
                    print("PASS: server ALLOW/MASK/BLOCK/HOLD, timeout and stale-draft controls")
                finally:
                    browser.terminate()
                    try:
                        browser.wait(5)
                    except subprocess.TimeoutExpired:
                        browser.kill()
                    for service in services:
                        service.shutdown()
    finally:
        store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--chromium", default="chromium", help="Chromium or Chrome for Testing executable"
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="n2sf-extension-") as scratch:
        run(args.chromium, Path(__file__).resolve().parents[2], Path(scratch))
