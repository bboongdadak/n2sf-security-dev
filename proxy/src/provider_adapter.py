import json
from urllib.parse import urlsplit

from mitmproxy import http

from contracts import ChatRequest


class LocalChatAdapter:
    host = "127.0.0.1"
    port = 18000
    path = "/chat"
    destination = f"http://{host}:{port}{path}"

    def matches(self, request: http.Request) -> bool:
        return (
            request.scheme == "http"
            and request.host == self.host
            and request.port == self.port
            and request.method == "POST"
            and urlsplit(request.path).path == self.path
        )

    @staticmethod
    def extract(request: http.Request) -> tuple[ChatRequest, dict[str, object]]:
        payload = request.json()
        return ChatRequest.model_validate(payload), payload

    @staticmethod
    def replace_prompt(
        request: http.Request, payload: dict[str, object], masked_prompt: str | None
    ) -> None:
        if masked_prompt is None:
            raise ValueError("A replacement prompt is required")
        # Preserve fields outside the validation model, including nested data.
        updated_payload = {**payload, "prompt": masked_prompt}
        request.content = json.dumps(updated_payload, allow_nan=False).encode("utf-8")
        request.headers["Content-Type"] = "application/json"
