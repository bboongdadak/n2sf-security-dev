"""Explicit mitmdump addon using the team's interception flow on one HTTP route."""

import asyncio
from contextvars import ContextVar
from pathlib import Path
from uuid import uuid4

import httpx
from contracts import DecisionRequest, DecisionResponse
from intercept import PENDING_EVENT_KEY, Interception
from mitmproxy import http
from mitmproxy.proxy import layer, layers
from mitmproxy.proxy.layers import modes
from mitmproxy.proxy.layers.http import HTTPMode
from mitmproxy.proxy.server_hooks import ServerConnectionHookData

from security_engine.synthetic_delivery.protocol import (
    CALLER_HEADER,
    HOST,
    MAX_CHAT_BYTES,
    RECEIVER_HOST,
    RECEIVER_PORT,
    REQUEST_HEADER,
    SERVICE_HEADER,
    TICKET_HEADER,
    TOKEN,
    Chat,
    exact_json_headers,
    matches_secret,
    unique_json,
)

REGISTRATION = "n2sf_synthetic_registration"


class SyntheticInterception(Interception):
    def __init__(self, port: int, history_path: Path, credentials: list[tuple[str, str]]) -> None:
        super().__init__()
        if not 1024 <= port <= 65535 or port == RECEIVER_PORT:
            raise ValueError("invalid_synthetic_decision_port")
        self.engine_url = f"http://{HOST}:{port}/decisions"
        self.engine_timeout = 230
        self.history_path = history_path
        self.credentials = tuple(credentials)
        tokens = [token for pair in self.credentials for token in pair]
        if (
            not 1 <= len(self.credentials) <= 8
            or any(len(pair) != 2 for pair in self.credentials)
            or len(set(tokens)) != len(tokens)
            or any(not TOKEN.fullmatch(token) for token in tokens)
        ):
            raise ValueError("invalid_synthetic_proxy_credentials")
        self.registration: ContextVar[int] = ContextVar("synthetic_proxy_registration")
        self.ticket: ContextVar[tuple[str, str] | None] = ContextVar("synthetic_ticket")

    def next_layer(self, nextlayer: layer.NextLayer) -> None:
        # Explicit proxy port accepts plaintext HTTP only, including before HTTP dispatch.
        context = nextlayer.context
        if len(context.layers) == 1 and isinstance(context.layers[0], modes.HttpProxy):
            nextlayer.layer = layers.HttpLayer(context, HTTPMode.regular)

    def http_connect(self, flow: http.HTTPFlow) -> None:
        flow.request.headers.clear()
        self.stop_request(flow, uuid4().hex, 403, "synthetic_http_only")

    def server_connect(self, data: ServerConnectionHookData) -> None:
        if data.server.address != (HOST, RECEIVER_PORT) or data.server.tls:
            data.server.error = "synthetic_origin_denied"

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        registrations = [
            index
            for index, (caller, _) in enumerate(self.credentials)
            if matches_secret(request.headers.get_all(CALLER_HEADER), caller)
        ]
        permitted = (
            flow.client_conn.peername is not None
            and flow.client_conn.peername[0] == HOST
            and self.adapter.matches(request)
            and request.path == "/chat"
            and request.headers.get_all("host") == [RECEIVER_HOST]
            and request.authority in ("", RECEIVER_HOST)
        )
        valid_json = exact_json_headers(request.headers.get_all, MAX_CHAT_BYTES)
        length = request.headers.get("content-length", "")
        request.headers = http.Headers()
        request.stream = False
        if not permitted or len(registrations) != 1:
            self.stop_request(flow, uuid4().hex, 403, "synthetic_proxy_request_denied")
        elif not valid_json:
            self.stop_request(flow, uuid4().hex, 400, "invalid_synthetic_chat")
        else:
            flow.metadata[REGISTRATION] = registrations[0]
            request.headers.update(
                {
                    "Host": RECEIVER_HOST,
                    "Content-Type": "application/json",
                    "Content-Length": length,
                }
            )
            super().requestheaders(flow)

    async def request(self, flow: http.HTTPFlow) -> None:
        if flow.response is not None:
            return
        registration = flow.metadata.pop(REGISTRATION, None)
        if registration is None:
            self.stop_request(flow, uuid4().hex, 403, "synthetic_proxy_request_denied")
            return
        request = flow.request
        try:
            chat = Chat.model_validate(unique_json(request.raw_content or b""))
            request.content = chat.wire()
        except (ValueError, RecursionError):
            self.stop_request(flow, uuid4().hex, 400, "invalid_synthetic_chat")
            return
        registration_token = self.registration.set(registration)
        ticket_token = self.ticket.set(None)
        try:
            await super().request(flow)
            event = flow.metadata.get(PENDING_EVENT_KEY)
            if flow.response is None:
                ticket = self.ticket.get()
                if (
                    event is None
                    or event["decision"] not in ("ALLOW", "MASK")
                    or (ticket is None or ticket[0] != event["request_id"])
                ):
                    raise ValueError("synthetic_forward_without_ticket")
                # Use the receiver's canonical bytes after the team addon rewrites MASK.
                outbound = Chat.model_validate(unique_json(request.raw_content or b""))
                request.content = outbound.wire()
                request.headers[TICKET_HEADER] = ticket[1]
                request.headers[REQUEST_HEADER] = ticket[0]
        except Exception:
            flow.metadata.pop(PENDING_EVENT_KEY, None)
            self.stop_request(flow, uuid4().hex, 503, "synthetic_forward_unavailable")
        finally:
            self.ticket.reset(ticket_token)
            self.registration.reset(registration_token)

    async def evaluate(self, request: DecisionRequest) -> DecisionResponse:
        _, service = self.credentials[self.registration.get()]
        async with asyncio.timeout(self.engine_timeout):
            async with httpx.AsyncClient(
                timeout=self.engine_timeout, trust_env=False, follow_redirects=False
            ) as client:
                response = await client.post(
                    self.engine_url,
                    json=request.model_dump(exclude_none=True),
                    headers={SERVICE_HEADER: service},
                )
                if response.status_code == 409 and response.json() == {
                    "detail": "synthetic_scope_unavailable"
                }:
                    return DecisionResponse(action="HOLD", reason_code="delivery_scope_unresolved")
                response.raise_for_status()
                decision = DecisionResponse.model_validate_json(response.content)
                tickets = response.headers.get_list(TICKET_HEADER)
                if (
                    decision.action in ("ALLOW", "MASK")
                    and len(tickets) == 1
                    and TOKEN.fullmatch(tickets[0])
                ):
                    self.ticket.set((request.request_id, tickets[0]))
                elif decision.action not in ("BLOCK", "HOLD") or tickets:
                    raise ValueError("invalid_synthetic_decision")
                return decision
