from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

Grade = Literal["O", "S", "C"]
Action = Literal["ALLOW", "MASK", "BLOCK", "HOLD"]
ReasonCode = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.-]{1,80}$")]


class DecisionModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class DecisionResponse(DecisionModel):
    action: Action
    reason_code: ReasonCode
    masked_prompt: str | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def check_replacement(self) -> Self:
        if self.action == "MASK":
            if self.masked_prompt is None or not self.masked_prompt.strip():
                raise ValueError("MASK requires a non-empty replacement")
        elif self.masked_prompt is not None:
            raise ValueError("Only MASK can return a replacement")
        return self


class DecisionOutcome(DecisionModel):
    response: DecisionResponse
    analysis_id: UUID
    original_grade: Grade | None
    effective_grade: Grade | None


class ReanalysisRequired(DecisionModel):
    status: Literal["reanalysis_required"] = "reanalysis_required"
    request_id: UUID
    original_analysis_id: UUID
    body_version: Literal[2] = 2
    prompt: str = Field(repr=False)


class DecisionRecord(DecisionModel):
    decision_id: UUID
    request_id: UUID
    analysis_id: UUID
    action: Action
    reason_code: ReasonCode
    policy_version: str
    created_at: AwareDatetime
    original_grade: Grade | None
    effective_grade: Grade | None


class ProxyDecision(DecisionResponse):
    request_id: UUID
    decision_id: UUID
    original_text_sha256: str
