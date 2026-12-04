"""Wire constraints shared by the dedicated proxy, decision gate and receiver."""

import hmac
import json
import re
from hashlib import sha256
from typing import Self

from pydantic import Field, model_validator

from schemas.decisions import DecisionModel, Identifier

HOST = "127.0.0.1"
RECEIVER_PORT = 38004
RECEIVER_HOST = f"{HOST}:{RECEIVER_PORT}"
DESTINATION = f"http://{RECEIVER_HOST}/chat"
CALLER_HEADER = "X-N2SF-Synthetic-Caller"
SERVICE_HEADER = "X-N2SF-Synthetic-Proxy"
TICKET_HEADER = "X-N2SF-Synthetic-Ticket"
REQUEST_HEADER = "X-N2SF-Synthetic-Request"
MAX_CHAT_BYTES = 16 * 1024
MAX_DECISION_BYTES = 2 * MAX_CHAT_BYTES
TOKEN = re.compile(r"[0-9a-f]{64}")


def matches_secret(values: list[str], expected: str) -> bool:
    return len(values) == 1 and hmac.compare_digest(
        values[0].encode("utf-8", errors="surrogateescape"), expected.encode()
    )


def exact_json_headers(get_all, maximum: int) -> bool:
    lengths = get_all("content-length")
    return (
        len(lengths) == 1
        and re.fullmatch(r"[1-9][0-9]{0,5}", lengths[0]) is not None
        and int(lengths[0]) <= maximum
        and get_all("content-type") == ["application/json"]
        and not get_all("content-encoding")
        and not get_all("transfer-encoding")
        and not get_all("origin")
    )


def unique_json(raw: bytes) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate_json_key")
            result[key] = value
        return result

    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError("expected_json_object")
    return data


def wire_digest(body: bytes) -> str:
    return sha256(body).hexdigest()


class Chat(DecisionModel):
    prompt: str = Field(min_length=1, repr=False)
    conversation_id: Identifier

    @model_validator(mode="after")
    def check_text(self) -> Self:
        if not self.prompt.strip() or len(self.wire()) > MAX_CHAT_BYTES:
            raise ValueError("invalid_synthetic_chat_size")
        return self

    def wire(self) -> bytes:
        return self.model_dump_json().encode("utf-8")
