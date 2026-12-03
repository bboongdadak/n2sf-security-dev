"""Run the team's enforcement path on explicitly proxied, supported web chat requests."""

import argparse
import asyncio
import json
import logging
import os
from pathlib import Path

from intercept import PENDING_EVENT_KEY, Interception
from mitmproxy import http, options
from mitmproxy.tools.dump import DumpMaster
from web_chat_payload import WebChatPayload, is_chat_path, is_chat_setup, parse_chat
from web_proxy_receipts import ProxyReceipts

from contracts import ChatRequest

PROVIDERS = ("chatgpt.com", "claude.ai", "gemini.google.com")
HEALTH_HOST = "n2sf-proxy.test"
RESULT_KEY = "n2sf_web_verdict"
logger = logging.getLogger(__name__)


def local_response(status: int, reason: str) -> http.Response:
    return http.Response.make(
        status,
        json.dumps({"reason_code": reason}).encode("ascii"),
        {"Content-Type": "application/json", "Cache-Control": "no-store"},
    )


def annotate(response: http.Response, event: dict, outcome: str) -> None:
    response.headers["X-N2SF-Action"] = event["decision"]
    response.headers["X-N2SF-Reason"] = event["reason_code"]
    response.headers["X-N2SF-Request-Id"] = event["request_id"]
    response.headers["X-N2SF-Outcome"] = outcome


class WebChatAdapter:
    def __init__(self, host: str):
        self.host = host
        self.destination = f"https://{host}"

    def matches(self, request: http.Request) -> bool:
        return request.method == "POST" and is_chat_path(self.host, request.path)

    def extract(self, request: http.Request) -> tuple[ChatRequest, WebChatPayload]:
        if request.headers.get("content-encoding", "identity").lower() != "identity":
            raise ValueError("unsupported content encoding")
        payload = parse_chat(
            self.host,
            request.path,
            request.headers.get("content-type", ""),
            request.raw_content or b"",
        )
        return ChatRequest(
            prompt=payload.prompt, conversation_id=payload.conversation_id
        ), payload

    @staticmethod
    def replace_prompt(
        request: http.Request, payload: WebChatPayload, masked_prompt: str
    ) -> None:
        request.content = payload.replace(masked_prompt)


class WebInterception(Interception):
    """Keep the team's original decision, rewrite, stop and outcome handling."""

    def __init__(
        self, host: str, engine_port: int, state_dir: Path, receipts: ProxyReceipts
    ):
        self.adapter = WebChatAdapter(host)
        self.engine_url = f"http://127.0.0.1:{engine_port}/decisions"
        self.engine_timeout = 30.0
        self.history_path = state_dir / "web-proxy-history.jsonl"
        self.receipts = receipts

    def stop_request(self, flow, request_id, status, reason_code, decision=None):
        super().stop_request(flow, request_id, status, reason_code, decision)
        event = {
            "request_id": request_id,
            "decision": decision or "HOLD",
            "reason_code": reason_code,
        }
        flow.metadata[RESULT_KEY] = event
        annotate(flow.response, event, "NOT_FORWARDED")

    def record_event(self, **event):
        super().record_event(**event)
        if event.get("decision"):
            try:
                self.receipts.enqueue(event)
            except OSError:
                logger.error(
                    "Could not queue admin receipt for request %s", event["request_id"]
                )


class WebProxy:
    def __init__(
        self, state_dir: Path, engine_port: int = 18001, admin_port: int = 8765
    ):
        self.receipts = ProxyReceipts(state_dir / "pending", admin_port)
        self.handlers = {
            host: WebInterception(host, engine_port, state_dir, self.receipts)
            for host in PROVIDERS
        }
        self.sender = None

    def running(self):
        self.receipts.recover()
        self.sender = asyncio.gather(self.receipts.run(), self.receipts.report_heartbeat())

    def done(self):
        if self.sender:
            self.sender.cancel()

    def http_connect(self, flow):
        if flow.request.host not in self.handlers or flow.request.port != 443:
            flow.response = local_response(403, "unsupported_proxy_destination")

    def tls_start_client(self, data):
        # Do not offer a proxy certificate for any other TLS name, even when
        # a client has already opened CONNECT to one of the approved sites.
        host = data.context.client.sni
        if host not in self.handlers or data.context.server.address != (host, 443):
            data.ssl_conn = None

    def requestheaders(self, flow):
        # Never stream a request body past the decision hook.
        flow.request.stream = False

    async def request(self, flow):
        if flow.response is not None:
            return
        # The proxy continues a flow after an addon exception. Authorize release
        # explicitly, including the operations that do not contain a chat body.
        flow.response = local_response(503, "proxy_decision_unavailable")
        request = flow.request
        if (
            request.scheme,
            request.host,
            request.port,
            request.method,
            request.path,
        ) == ("http", HEALTH_HOST, 80, "GET", "/health"):
            flow.response = http.Response.make(
                200,
                b'{"service":"n2sf-team-proxy","status":"ok"}',
                {"Content-Type": "application/json", "Cache-Control": "no-store"},
            )
            return

        handler = self.handlers.get(request.host)
        if (
            handler is None
            or request.scheme != "https"
            or request.port != 443
            or flow.client_conn.sni != request.host
            or request.host_header not in (request.host, f"{request.host}:443")
        ):
            flow.response = local_response(403, "unsupported_proxy_destination")
            return

        if request.method in ("GET", "HEAD", "OPTIONS") and not (
            is_chat_path(request.host, request.path)
            or request.raw_content
            or "upgrade" in request.headers
        ):
            flow.response = None
            return
        if not handler.adapter.matches(request):
            # An empty POST can initialize a page without transmitting a chat.
            # Keep ambiguous writes (including mixed RPC batches) stopped.
            if (
                request.method == "POST"
                and "upgrade" not in request.headers
                and "content-encoding" not in request.headers
                and is_chat_setup(
                    request.host,
                    request.path,
                    request.headers.get("content-type", ""),
                    request.raw_content or b"",
                )
            ):
                flow.response = None
                return
            flow.response = local_response(403, "unsupported_web_operation")
            return

        try:
            await handler.request(flow)
        except Exception:  # noqa: BLE001 - keep the local stop response and avoid logging user input
            logger.error("Unable to process a protected chat request.")
            return
        event = flow.metadata.get(PENDING_EVENT_KEY)
        if event and event["decision"] in ("ALLOW", "MASK"):
            try:
                self.receipts.begin(event)
            except OSError:
                flow.metadata.pop(PENDING_EVENT_KEY)
                handler.stop_request(
                    flow,
                    event["request_id"],
                    503,
                    "proxy_audit_unavailable",
                    event["decision"],
                )
                return
            flow.response = None

    def responseheaders(self, flow):
        for name in list(flow.response.headers):
            if name.lower().startswith("x-n2sf-"):
                del flow.response.headers[name]
        event = flow.metadata.get(PENDING_EVENT_KEY)
        if event:
            annotate(flow.response, event, "UPSTREAM_RESPONDED")
            # A streaming response may remain open long after its headers arrive.
            # Record the HTTP observation now, without claiming message delivery.
            self.handlers[flow.request.host].response(flow)
        elif RESULT_KEY in flow.metadata:
            annotate(flow.response, flow.metadata[RESULT_KEY], "NOT_FORWARDED")
        # Preserve the site's streaming replies and avoid buffering answers.
        flow.response.stream = True

    def response(self, flow):
        handler = self.handlers.get(flow.request.host)
        if handler and PENDING_EVENT_KEY in flow.metadata:
            handler.response(flow)

    def error(self, flow):
        handler = self.handlers.get(flow.request.host)
        if handler and PENDING_EVENT_KEY in flow.metadata:
            handler.error(flow)


def make_master(
    state_dir: Path,
    listen_port: int = 18081,
    engine_port: int = 18001,
    admin_port: int = 8765,
) -> DumpMaster:
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    opts = options.Options(
        mode=["regular"],
        confdir=str(state_dir / "tls"),
        listen_host="127.0.0.1",
        listen_port=listen_port,
        upstream_cert=False,
        ssl_insecure=False,
        http3=False,
        rawtcp=False,
        websocket=False,
    )
    master = DumpMaster(opts, with_termlog=False, with_dumper=False)
    opts.update(
        connection_strategy="lazy",
        stream_large_bodies=None,
        body_size_limit="16m",
        onboarding=False,
    )
    master.addons.add(WebProxy(state_dir, engine_port, admin_port))
    return master


async def serve(state_dir: Path, port: int):
    master = make_master(state_dir, port)
    await master.run()


if __name__ == "__main__":
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / ".local" / "state")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, default=base / "N2SF" / "web-proxy")
    parser.add_argument("--port", type=int, default=18081)
    args = parser.parse_args()
    asyncio.run(serve(args.state_dir, args.port))
