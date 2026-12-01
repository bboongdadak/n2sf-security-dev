"""Loopback Chrome extension demonstration with an independent, fixed local receiver."""

import hmac
import json
import re
import secrets
import socket
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import partial
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from uuid import UUID, uuid4

from sqlalchemy.exc import SQLAlchemyError

from security_engine.api.admin_models import AnalysisIngest, DecisionIngest, TransmissionIngest
from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    InputContext,
    InputData,
    InputDirection,
    ScopeKey,
)
from security_engine.engines.classification import (
    ClassificationPolicy,
    PublicApproval,
    RawDetector,
    RawPatternRule,
    SecurityGrade,
    classify,
)
from security_engine.storage.admin import AdminStore, AuditConflict, AuditNotFound, text_digest

DEMO_HOST = "n2sf-demo.test:18000"
DEMO_ORIGIN = f"http://{DEMO_HOST}"
MAX_BODY = 32768
PUBLIC_TEXT = "새빛 프로젝트의 공개 일정은 12월 20일입니다."
MASKED_TEXT = "공유 코드 [마스킹됨]"
SCOPE = ScopeKey(
    organization_id="extension-demo-org",
    principal_id="extension-demo-user",
    session_id="extension-demo-session",
    recipient_scope_id="extension-demo-receiver",
)
POLICY = ClassificationPolicy(
    policy_id="extension-demo-classification",
    version="1.1",
    organization_id=SCOPE.organization_id,
    raw_rules=(
        RawPatternRule(
            rule_id="key-header", grade=SecurityGrade.C, detector=RawDetector.PRIVATE_KEY_HEADER
        ),
    ),
    public_approvals=(
        PublicApproval(rule_id="approved-schedule", text=PUBLIC_TEXT),
        PublicApproval(rule_id="masked-demo-code", text=MASKED_TEXT),
    ),
)
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
STORE_ERRORS = (AuditConflict, AuditNotFound, SQLAlchemyError)


def analyze(store, context, prompt, variant):
    result = AnalysisResult(
        input=InputData(input_id=uuid4(), context=context, text=prompt),
        metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic-extension-text-check"),
        status=AnalysisStatus.SUCCESS,
    )
    store.ingest_analysis(AnalysisIngest(result=result, scope=SCOPE, variant=variant))
    recommendation = classify(result, POLICY)
    store.ingest_classification(recommendation)
    return result, recommendation


def receipt_proof(secret: bytes, request_id: UUID, prompt: str) -> str:
    data = f"{request_id}:{SCOPE.recipient_scope_id}:{text_digest(prompt)}"
    return hmac.digest(secret, data.encode("utf-8"), "sha256").hex()


def receiver_auth(secret: bytes) -> str:
    return hmac.digest(secret, b"receiver-auth", "sha256").hex()


def deliver(receiver_port, secret, request_id, prompt):
    """Send only to our receiver, and accept only its proof for this request and body."""
    client = HTTPConnection("127.0.0.1", receiver_port, timeout=3)
    try:
        client.request(
            "POST",
            "/receive",
            json.dumps({"request_id": str(request_id), "prompt": prompt}),
            {"Content-Type": "application/json", "X-Demo-Auth": receiver_auth(secret)},
        )
        response = client.getresponse()
        if response.status != 200:
            return False
        data = json.loads(response.read(1024))
        proof = data.get("proof") if isinstance(data, dict) else None
        return isinstance(proof, str) and hmac.compare_digest(
            proof.encode("utf-8"), receipt_proof(secret, request_id, prompt).encode("ascii")
        )
    except (OSError, ValueError, HTTPException):
        return False
    finally:
        client.close()


class DemoGateway:
    def __init__(self, store, receiver_port, receiver_secret):
        self.store = store
        self.receiver_port = receiver_port
        self.receiver_secret = receiver_secret

    def handle_prompt(self, prompt):
        request_id = uuid4()
        context = InputContext(
            request_id=request_id,
            direction=InputDirection.INPUT,
            principal_id=SCOPE.principal_id,
            organization_id=SCOPE.organization_id,
            session_id=SCOPE.session_id,
            destination_id="extension-local-chat",
            received_at=datetime.now(UTC),
        )
        try:
            final, grade = analyze(self.store, context, prompt, "original")
            original_grade = grade.recommended_grade
            if grade.recommended_grade == SecurityGrade.C:
                action, reason = "BLOCK", "restricted_content"
            elif re.fullmatch(r"공유 코드 DEMO-[0-9]{4}", prompt):
                final, grade = analyze(self.store, context, MASKED_TEXT, "masked")
                if grade.recommended_grade == SecurityGrade.O and not grade.review_required:
                    action, reason = "MASK", "demo_code_masked"
                else:
                    action, reason = "HOLD", "mask_review_required"
            elif grade.recommended_grade == SecurityGrade.O and not grade.review_required:
                action, reason = "ALLOW", "public_approved"
            else:
                action, reason = "HOLD", "review_required"
            decision = DecisionIngest(
                decision_id=uuid4(),
                request_id=request_id,
                analysis_id=final.metadata.analysis_id,
                action=action,
                reason_code=reason,
                policy_version="extension-demo-flow-v2",
                created_at=datetime.now(UTC),
            )
            self.store.ingest_decision(decision)
            reply = {
                "action": action,
                "reason_code": reason,
                "request_id": str(request_id),
                "recommended_grade": original_grade,
            }
            attempt = dict(
                request_id=request_id, decision_id=decision.decision_id, attempt_id=uuid4()
            )
            if action in {"BLOCK", "HOLD"}:
                self.record(attempt, "NOT_FORWARDED")
                return (403 if action == "BLOCK" else 422), reply
            payload = final.input.text
            attempt.update(
                payload_analysis_id=final.metadata.analysis_id,
                payload_text_hash=text_digest(payload),
            )
            # Durably reserve an uncertain observation before the network side effect.
            self.record(attempt, "UPSTREAM_UNCONFIRMED")
        except STORE_ERRORS:
            return 503, {
                "action": "HOLD",
                "reason_code": "audit_unavailable",
                "request_id": str(request_id),
            }
        if not deliver(self.receiver_port, self.receiver_secret, request_id, payload):
            return 503, {**reply, "reason_code": "delivery_unknown"}
        try:
            self.record(
                attempt,
                "UPSTREAM_RESPONDED",
                upstream_status=200,
                actual_recipient_scope_id=SCOPE.recipient_scope_id,
                verified_delivery=True,
            )
        except STORE_ERRORS:
            return 503, {**reply, "reason_code": "audit_finalize_failed"}
        return 200, {**reply, "received_text": payload}

    def record(self, attempt, outcome, **verified):
        self.store.ingest_transmission(
            TransmissionIngest(
                event_id=uuid4(),
                observed_at=datetime.now(UTC),
                outcome=outcome,
                **attempt,
                **verified,
            )
        )


class LocalServer(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(5)
        return conn, addr

    def handle_error(self, request, client_address):
        # This demo accepts free text. Never print exception details or request lines.
        pass


class LocalHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def respond(self, status, content, mime, headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        self.end_headers()
        self.wfile.write(content)

    def send_json(self, status, obj, headers=()):
        self.respond(
            status, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json", headers
        )

    def read_object(self):
        lengths = self.headers.get_all("Content-Length", [])
        if (
            len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,5}", lengths[0])
            or "Transfer-Encoding" in self.headers
            or not 0 < int(lengths[0]) <= MAX_BODY
            or self.headers.get_content_type() != "application/json"
        ):
            raise ValueError("invalid body")
        data = self.rfile.read(int(lengths[0]))
        if len(data) != int(lengths[0]):
            raise ValueError("incomplete body")
        obj = json.loads(data.decode("utf-8"))
        if not isinstance(obj, dict) or not isinstance(obj.get("prompt"), str):
            raise ValueError("invalid prompt")
        if not obj["prompt"].strip() or len(obj["prompt"].encode("utf-8")) > 8192:
            raise ValueError("invalid prompt")
        return obj


class ReceiverHandler(LocalHandler):
    def __init__(self, *args, secret, **kwargs):
        self.secret = secret
        super().__init__(*args, **kwargs)

    def do_POST(self):
        auth = self.headers.get("X-Demo-Auth", "").encode()
        if self.path != "/receive" or not hmac.compare_digest(
            auth, receiver_auth(self.secret).encode()
        ):
            self.send_json(403, {"reason_code": "receiver_auth_required"})
            return
        try:
            obj = self.read_object()
            request_id = UUID(obj["request_id"])
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            self.send_json(400, {"reason_code": "invalid_request"})
            return
        self.send_json(200, {"proof": receipt_proof(self.secret, request_id, obj["prompt"])})


class GatewayHandler(LocalHandler):
    def __init__(self, *args, gateway, assets, **kwargs):
        self.gateway, self.assets = gateway, assets
        super().__init__(*args, **kwargs)

    def demo_path(self):
        if self.headers.get_all("Host") == [DEMO_HOST] and self.path.startswith(DEMO_ORIGIN + "/"):
            return self.path[len(DEMO_ORIGIN) :]
        return None

    def do_CONNECT(self):
        self.send_json(403, {"reason_code": "unsupported_destination"})

    def do_GET(self):
        path = self.demo_path()
        if path is None:
            self.send_json(403, {"reason_code": "unsupported_destination"})
            return
        if path == "/health":
            self.send_json(200, {"service": "n2sf-extension-demo", "status": "ok"})
            return
        if path not in ASSETS:
            self.send_json(404, {"reason_code": "unknown_route"})
            return
        filename, mime = ASSETS[path]
        try:
            content = (self.assets / filename).read_bytes()
        except OSError:
            self.send_json(503, {"reason_code": "demo_page_unavailable"})
            return
        self.respond(200, content, mime)

    def do_POST(self):
        if self.demo_path() != "/chat" or self.headers.get_all("Origin") != [DEMO_ORIGIN]:
            self.send_json(403, {"reason_code": "invalid_target_or_origin"})
            return
        try:
            obj = self.read_object()
            if obj.keys() != {"prompt"}:
                raise ValueError("invalid fields")
        except (ValueError, RecursionError):
            self.send_json(400, {"reason_code": "invalid_request"})
            return
        status, reply = self.gateway.handle_prompt(obj["prompt"])
        headers = ()
        if status in (200, 403, 422):
            headers = (
                ("X-N2SF-Action", reply["action"]),
                ("X-N2SF-Grade", reply["recommended_grade"] or "UNRESOLVED"),
                ("X-N2SF-Outcome", "RECEIVED" if status == 200 else "NOT_FORWARDED"),
            )
        self.send_json(status, reply, headers)


@contextmanager
def open_gateway(store: AdminStore, assets: Path, *, proxy_port=18080, receiver_port=18000):
    """Bind both sockets before accepting traffic; use port 0 for isolated tests."""
    secret = secrets.token_bytes(32)
    with LocalServer(
        ("127.0.0.1", receiver_port), partial(ReceiverHandler, secret=secret)
    ) as receiver:
        gateway = DemoGateway(store, receiver.server_port, secret)
        handler = partial(GatewayHandler, gateway=gateway, assets=assets)
        with LocalServer(("127.0.0.1", proxy_port), handler) as proxy:
            thread = Thread(target=receiver.serve_forever, daemon=True)
            thread.start()
            try:
                yield proxy
            finally:
                receiver.shutdown()
                thread.join()
