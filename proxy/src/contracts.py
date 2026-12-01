from typing import Literal

from pydantic import BaseModel, Field, model_validator


class ChatRequest(BaseModel):
    prompt: str = Field(min_length=1)
    conversation_id: str | None = None


class DecisionRequest(ChatRequest):
    request_id: str
    destination: str


class DecisionResponse(BaseModel):
    action: Literal["ALLOW", "MASK", "BLOCK", "HOLD"]
    reason_code: str = Field(pattern=r"^[a-zA-Z0-9_.-]{1,80}$")
    masked_prompt: str | None = None

    @model_validator(mode="after")
    def require_masked_prompt(self) -> "DecisionResponse":
        if self.action == "MASK" and (
            self.masked_prompt is None or not self.masked_prompt.strip()
        ):
            raise ValueError("MASK requires a non-empty masked_prompt")
        return self
