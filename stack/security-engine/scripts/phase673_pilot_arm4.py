"""Extension boundary for a future independent LLM-only arm."""

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True, slots=True)
class Arm4Request:
    case_id: str
    attempt_id: str
    repeat: int
    # Canonical, authorized authored projection. Build it independently of the fixed arms.
    projection: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class Arm4Outcome:
    request_sha256: str
    status: str
    prediction: dict | None = field(repr=False)
    input_tokens: int | None
    output_tokens: int | None
    error_code: str | None = None


class Arm4Runner(Protocol):
    async def evaluate(self, request: Arm4Request) -> Arm4Outcome: ...


FUTURE_BUDGET = {
    "repeats": 3,
    "requests_per_attempt_repeat": 1,
    "automatic_retries": 0,
    "total_generation_limit": 18,
    "input_tokens_per_request": 3584,
    "output_tokens_per_request": 512,
    "context_tokens": 4096,
    "timeout_seconds": 120,
}
