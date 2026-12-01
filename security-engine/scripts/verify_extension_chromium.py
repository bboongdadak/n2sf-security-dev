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
from unittest.mock import patch

import uvicorn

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
            # Permit back-to-back test runs after completed connections enter TIME_WAIT.
            patch.object(LocalServer, "allow_reuse_address", os.name != "nt"),
            open_gateway(store, assets, receiver_port=0) as gw,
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
                    path.read_text(encoding="utf-8").replace(original, dashboard), encoding="utf-8"
                )
            script = (fixtures / "check-popup.js").read_text(encoding="utf-8")
            endpoint = f"http://127.0.0.1:{reporter.server_port}"
            (ext / "src/check-popup.js").write_text(
                script.replace("COLLECTOR", endpoint).replace("AUDITURL", dashboard),
                encoding="utf-8",
            )
            services = [reporter, provider, gw]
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
                    if not done.wait(60) or statuses[-1] != "/result/passed":
                        raise RuntimeError(
                            f"Chromium extension check failed: {statuses or ['no callback']}"
                        )
                    counts = store.overview()
                    expected = [
                        "새빛 프로젝트의 공개 일정은 12월 20일입니다.",
                        "공유 코드 [마스킹됨]",
                        "공유 코드 [마스킹됨]",
                    ]
                    for host, received in seen.items():
                        allowed = expected + (
                            ["공유 코드 DEMO-1234"] if host == "chatgpt.com" else []
                        )
                        if received != allowed:
                            raise RuntimeError(f"Unexpected synthetic receiver result for {host}")
                    if (
                        counts["total_requests"] != 4 + counts["transmissions"]["BROWSER_ONLY"]
                        or counts["transmissions"]["NOT_FORWARDED"] != 2
                        or counts["transmissions"]["UPSTREAM_RESPONDED"] != 2
                    ):
                        raise RuntimeError("unexpected audit or receiver totals")
                    for host in PROVIDERS:
                        rows = store.list_requests(q=host, outcome="BROWSER_ONLY")["items"]
                        for reason, expected_count in (
                            ("public_approved", 1),
                            ("restricted_key", 1),
                            ("public_unconfirmed", 1),
                            ("shared_code", 2),
                            ("mask_unconfirmed", 5),
                        ):
                            if sum(row["reason_code"] == reason for row in rows) != expected_count:
                                raise RuntimeError(f"Missing or duplicate {host} browser {reason}")
                    print(
                        "PASS: browser decisions reached the dashboard without duplicate gestures"
                    )
                    print("PASS: one masked receipt per accepted edit, zero for unconfirmed edits")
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
