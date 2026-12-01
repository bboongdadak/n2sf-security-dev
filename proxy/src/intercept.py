import asyncio
import json
import logging
import math
import os
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from mitmproxy import http

from contracts import ChatRequest, DecisionRequest, DecisionResponse

TARGET_HOST = "127.0.0.1"
TARGET_PORT = 18000
TARGET_PATH = "/chat"
DESTINATION = f"http://{TARGET_HOST}:{TARGET_PORT}{TARGET_PATH}"
PENDING_EVENT_KEY = "n2sf_pending_history"
logger = logging.getLogger(__name__)


class Interception:
    def __init__(self) -> None:
        self.engine_url = os.getenv(
            "ENGINE_DECISION_URL", "http://127.0.0.1:18001/decisions"
        )
        self.engine_timeout = float(os.getenv("ENGINE_TIMEOUT_SECONDS", "1.5"))
        if not math.isfinite(self.engine_timeout) or self.engine_timeout <= 0:
            raise ValueError("ENGINE_TIMEOUT_SECONDS must be finite and positive")

        self.history_path = Path(os.getenv("HISTORY_EVENTS_PATH", "history_events.jsonl"))

    @staticmethod
    def matches_target(request: http.Request) -> bool:
        return (
            request.scheme == "http"
            and request.host == TARGET_HOST
            and request.port == TARGET_PORT
            and request.method == "POST"
            and urlsplit(request.path).path == TARGET_PATH
        )

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        if self.matches_target(flow.request):
            flow.request.stream = False

    async def request(self, flow: http.HTTPFlow) -> None:
        if not self.matches_target(flow.request):
            return

        request_id = uuid4().hex
        try:
            payload = flow.request.json()
            chat = ChatRequest.model_validate(payload)
        except (TypeError, ValueError, RecursionError):
            self.stop_request(flow, request_id, 400, "invalid_request")
            return

        request = DecisionRequest(
            request_id=request_id,
            destination=DESTINATION,
            prompt=chat.prompt,
            conversation_id=chat.conversation_id,
        )
        try:
            decision = await self.evaluate(request)
        except (TimeoutError, httpx.TimeoutException):
            self.stop_request(flow, request_id, 503, "engine_timeout")
            return
        except (httpx.HTTPError, httpx.InvalidURL, ValueError):
            self.stop_request(flow, request_id, 503, "engine_unavailable")
            return

        if decision.action in ("BLOCK", "HOLD"):
            # HOLD uses 403 until the team agrees on its status code.
            self.stop_request(flow, request_id, 403, decision.reason_code, decision.action)
            return

        if decision.action == "MASK":
            payload["prompt"] = decision.masked_prompt
            try:
                flow.request.content = json.dumps(payload, allow_nan=False).encode("utf-8")
            except (ValueError, RecursionError):
                self.stop_request(flow, request_id, 503, "mask_rewrite_failed", decision.action)
                return
            flow.request.headers["Content-Type"] = "application/json"

        flow.metadata[PENDING_EVENT_KEY] = {
            "request_id": request_id,
            "destination": DESTINATION,
            "decision": decision.action,
            "reason_code": decision.reason_code,
        }

    async def evaluate(self, request: DecisionRequest) -> DecisionResponse:
        async with asyncio.timeout(self.engine_timeout):
            async with httpx.AsyncClient(
                timeout=self.engine_timeout, trust_env=False
            ) as client:
                response = await client.post(
                    self.engine_url, json=request.model_dump(exclude_none=True)
                )
                response.raise_for_status()
                decision = DecisionResponse.model_validate_json(response.content)
                if decision.action == "MASK" and decision.masked_prompt == request.prompt:
                    raise ValueError("MASK must change the original prompt")
                return decision

    def stop_request(
        self,
        flow: http.HTTPFlow,
        request_id: str,
        status: int,
        reason_code: str,
        decision: str | None = None,
    ) -> None:
        flow.response = http.Response.make(
            status,
            json.dumps({"request_id": request_id, "reason_code": reason_code}),
            {"Content-Type": "application/json"},
        )
        self.record_event(
            request_id=request_id,
            destination=DESTINATION,
            decision=decision,
            reason_code=reason_code,
            outcome="NOT_FORWARDED",
        )

    def response(self, flow: http.HTTPFlow) -> None:
        event = flow.metadata.pop(PENDING_EVENT_KEY, None)
        if event is not None and flow.response is not None:
            self.record_event(
                **event,
                outcome="UPSTREAM_RESPONDED",
                upstream_status=flow.response.status_code,
            )

    def error(self, flow: http.HTTPFlow) -> None:
        event = flow.metadata.pop(PENDING_EVENT_KEY, None)
        if event is not None:
            self.record_event(**event, outcome="UPSTREAM_UNCONFIRMED")

    def record_event(self, **event: object) -> None:
        entry = {"timestamp": datetime.now(UTC).isoformat(), **event}
        try:
            with self.history_path.open("a", encoding="utf-8") as output:
                output.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            logger.error("Could not write history event %s", event["request_id"])


addons = [Interception()]
