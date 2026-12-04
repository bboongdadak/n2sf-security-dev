"""Run one authenticated test request through a TLS-only loopback ingress."""

import hmac
import os
import shutil
import socket
import ssl
import subprocess
from asyncio import Lock
from collections.abc import Callable
from hashlib import sha256
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory

import httpx
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from security_engine.storage.admin import admin_request_id
from security_engine.synthetic_delivery.protocol import HOST, MAX_CHAT_BYTES, Chat
from security_engine.synthetic_delivery.runtime import _listen, _serve

ROUTE = "/synthetic-chat"
LOCAL_KEY = "X-N2SF-Demo-Key"
LEAF_EXTENSIONS = """basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
"""


def openssl(binary: str, directory: Path, *arguments: str, success: bool = True) -> None:
    result = subprocess.run(
        [binary, *arguments], cwd=directory, capture_output=True, timeout=12, check=False
    )
    codes = (0,) if success else (2,)
    if result.returncode not in codes:
        raise RuntimeError("synthetic_openssl_check_failed")


def make_ca(binary: str, directory: Path, name: str) -> None:
    openssl(
        binary,
        directory,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-sha256",
        "-subj",
        f"/CN=N2SF synthetic {name} {token_hex(8)}",
        "-addext",
        "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout",
        f"{name}.key",
        "-out",
        f"{name}.pem",
    )


def issue_local_leaf(binary: str, directory: Path) -> None:
    make_ca(binary, directory, "session-ca")
    make_ca(binary, directory, "wrong-ca")
    (directory / "leaf.ext").write_text(LEAF_EXTENSIONS, encoding="ascii")
    openssl(
        binary,
        directory,
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=N2SF synthetic loopback",
        "-keyout",
        "loopback.key",
        "-out",
        "loopback.csr",
    )
    openssl(
        binary,
        directory,
        "x509",
        "-req",
        "-days",
        "1",
        "-sha256",
        "-in",
        "loopback.csr",
        "-CA",
        "session-ca.pem",
        "-CAkey",
        "session-ca.key",
        "-set_serial",
        f"0x{token_hex(16)}",
        "-extfile",
        "leaf.ext",
        "-out",
        "loopback.pem",
    )
    for key in directory.glob("*.key"):
        key.chmod(0o600)


def default_trust_fingerprint() -> str:
    authorities = ssl.create_default_context().get_ca_certs(binary_form=True)
    return sha256(
        b"".join(sorted(sha256(certificate).digest() for certificate in authorities))
    ).hexdigest()


def assert_rejected(context: ssl.SSLContext, port: int, *, name: str = HOST) -> None:
    try:
        with socket.create_connection((HOST, port), timeout=4) as connection:
            with context.wrap_socket(connection, server_hostname=name):
                pass
    except ssl.SSLCertVerificationError:
        return
    raise RuntimeError("invalid_synthetic_certificate_accepted")


def create_ingress(
    port: int,
    access_key: str,
    expected: Chat,
    send: Callable[[Chat], httpx.Response],
) -> FastAPI:
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    one_shot = Lock()
    forwarded = False

    @app.middleware("http")
    async def verify_scope(request: Request, call_next):
        keys = request.headers.getlist(LOCAL_KEY)
        if (
            request.client is None
            or request.client.host != HOST
            or request.headers.getlist("Host") != [f"{HOST}:{port}"]
            or len(keys) != 1
            or not hmac.compare_digest(keys[0].encode("latin-1"), access_key.encode("ascii"))
            or request.scope["scheme"] != "https"
            or request.url.path != ROUTE
            or request.url.query
            or request.method != "POST"
        ):
            return JSONResponse({"reason": "synthetic_https_scope_denied"}, status_code=403)
        return await call_next(request)

    @app.post(ROUTE)
    async def forward(request: Request):
        nonlocal forwarded
        body = bytearray()
        async for entry in request.stream():
            if len(body) + len(entry) > MAX_CHAT_BYTES:
                return JSONResponse({"reason": "synthetic_https_body_invalid"}, status_code=413)
            body.extend(entry)
        try:
            chat = Chat.model_validate_json(body)
            if chat != expected:
                raise ValueError("synthetic_https_expected_sample_mismatch")
        except (ValidationError, ValueError):
            return JSONResponse({"reason": "synthetic_https_body_invalid"}, status_code=400)
        async with one_shot:
            if forwarded:
                return JSONResponse({"reason": "synthetic_https_already_used"}, status_code=409)
            forwarded = True
        reply = await run_in_threadpool(send, chat)
        request_id = admin_request_id(reply.json()["request_id"])
        return JSONResponse({"request_id": str(request_id)}, status_code=reply.status_code)

    return app


def verify_https(
    chat: Chat,
    send: Callable[[Chat], httpx.Response],
    admin_port: int,
) -> None:
    binary = shutil.which("openssl")
    if binary is None:
        raise RuntimeError("synthetic_https_openssl_missing")
    trust_before = default_trust_fingerprint()
    with TemporaryDirectory(prefix="n2sf-demo-tls-", dir="/tmp") as temporary:
        root = Path(temporary)
        print(f"HTTPS 검증 PID {os.getpid()}", flush=True)
        print(f"HTTPS 전용 임시 경로 {root}", flush=True)
        issue_local_leaf(binary, root)
        verify_args = ("verify", "-purpose", "sslserver", "-verify_ip", HOST, "loopback.pem")
        openssl(binary, root, *verify_args, success=False)
        leaf_pem = (root / "loopback.pem").read_bytes()
        temporary_key = token_hex(32)
        with _listen(0) as listener:
            port = listener.getsockname()[1]
            ingress = create_ingress(port, temporary_key, chat, send)
            tls = (root / "loopback.pem", root / "loopback.key")
            with _serve(ingress, listener, tls=tls):
                print(f"HTTPS 전용 포트 {port}", flush=True)
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.load_verify_locations(cafile=root / "session-ca.pem")
                wrong = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                wrong.load_verify_locations(cafile=root / "wrong-ca.pem")
                assert_rejected(ssl.create_default_context(), port)
                assert_rejected(wrong, port)
                assert_rejected(context, port, name="unregistered.invalid")
                print("기본 신뢰·다른 CA·다른 이름에서 TLS 검증 거절", flush=True)
                url = f"https://{HOST}:{port}"
                headers = {LOCAL_KEY: temporary_key, "Content-Type": "application/json"}
                with httpx.Client(
                    verify=context, trust_env=False, follow_redirects=False, timeout=235
                ) as client:
                    rejection_checks = (
                        client.post(url + ROUTE, content=chat.wire()).status_code,
                        client.post(
                            url + ROUTE,
                            headers={**headers, LOCAL_KEY: "wrong"},
                            content=chat.wire(),
                        ).status_code,
                        client.get(url + ROUTE, headers=headers).status_code,
                        client.post(
                            url + ROUTE + "?outside=1", headers=headers, content=chat.wire()
                        ).status_code,
                        client.post(
                            url + "/other", headers=headers, content=chat.wire()
                        ).status_code,
                        client.post(
                            url + ROUTE,
                            headers={**headers, "Host": f"localhost:{port}"},
                            content=chat.wire(),
                        ).status_code,
                        client.post(
                            url + ROUTE,
                            headers=headers,
                            json={**chat.model_dump(), "destination": "https://outside.invalid"},
                        ).status_code,
                    )
                    correct_shape_change = client.post(
                        url + ROUTE,
                        headers=headers,
                        content=chat.model_copy(update={"prompt": "다른 합성 안내."}).wire(),
                    )
                    if rejection_checks != (403, 403, 403, 403, 403, 403, 400):
                        raise RuntimeError("synthetic_https_scope_test_failed")
                    if correct_shape_change.status_code != 400:
                        raise RuntimeError("synthetic_https_scope_test_failed")
                    with httpx.Client(trust_env=False, timeout=5) as audit:
                        summary_url = f"http://{HOST}:{admin_port}/api/demo/summary"
                        res = audit.get(summary_url)
                        res.raise_for_status()
                        if res.json()["items"]:
                            raise RuntimeError("synthetic_https_rejection_reached_decision")
                        accepted = client.post(url + ROUTE, headers=headers, content=chat.wire())
                        accepted.raise_for_status()
                        request_id = accepted.json()["request_id"]
                        replay = client.post(url + ROUTE, headers=headers, content=chat.wire())
                        if replay.status_code != 409:
                            raise RuntimeError("synthetic_https_replay_not_refused")
                        res = audit.get(summary_url)
                        res.raise_for_status()
                        (record,) = res.json()["items"]
                        if (
                            record["request_id"] != request_id
                            or record["action"] != "ALLOW"
                            or not record["verified_delivery"]
                        ):
                            raise RuntimeError("synthetic_https_delivery_unverified")
                print("허용 범위 밖 요청과 동일 요청 재전송 거절", flush=True)
                print(f"HTTPS 인증된 합성 요청 1건 수신 확인 {request_id}", flush=True)
    if root.exists():
        raise RuntimeError("synthetic_https_key_cleanup_failed")
    if default_trust_fingerprint() != trust_before:
        raise RuntimeError("synthetic_default_trust_changed")
    with TemporaryDirectory(prefix="n2sf-demo-public-cert-check-", dir="/tmp") as proof:
        path = Path(proof)
        (path / "loopback.pem").write_bytes(leaf_pem)
        openssl(binary, path, *verify_args, success=False)
    print("이전 인증서 기본 신뢰 검증 실패, 임시 저장소 제거, WSL 기본 신뢰 동일", flush=True)
