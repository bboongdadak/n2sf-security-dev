from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

Grade = Literal["O", "S", "C"]
Action = Literal["ALLOW", "MASK", "BLOCK", "HOLD"]
Identifier = Annotated[str, Field(min_length=1, pattern=r"^\S+$")]
RequestId = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.-]{1,128}$")]
ReasonCode = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.-]{1,80}$")]
BodyVersion = Annotated[int, Field(ge=1)]


class DecisionModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)


class DecisionRequest(DecisionModel):
    request_id: RequestId
    destination: Identifier
    prompt: str = Field(min_length=1, repr=False)
    conversation_id: str | None = None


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


class Classification(DecisionModel):
    original_grade: Grade
    effective_grade: Grade | None = None


class GeneralClassification(DecisionModel):
    status: Literal["GENERAL"]
    category: Identifier
    original_grade: None = None
    effective_grade: Grade | None = None


class CombinationRisk(DecisionModel):
    detected: bool
    risk_level: Identifier | None = None
    reason: str | None = Field(default=None, repr=False)
    related_analysis_ids: list[Identifier] | None = None


class AggregationResult(DecisionModel):
    schema_version: Literal["0.1"]
    request_id: RequestId
    analysis_id: Identifier
    principal_id: Identifier
    session_id: Identifier
    direction: Literal["input", "output"]
    destination_id: Identifier
    analysis_status: Literal["success", "partial", "failed"]
    classification: Classification | GeneralClassification
    combination_risk: CombinationRisk | None = None


class RequestContext(DecisionModel):
    request_id: RequestId
    principal_id: Identifier
    session_id: Identifier
    conversation_id: str | None = None
    permissions: frozenset[Identifier] | None = None


class BoundAnalysis(DecisionModel):
    body_version: BodyVersion
    prompt: str = Field(min_length=1, repr=False)
    result: AggregationResult
    mask_targets: tuple[str, ...] = Field(default=(), repr=False)
    # A trusted provider may bind an independent classification to this same snapshot.
    confirmed_original_grade: Grade | None = None


class DecisionRecord(DecisionModel):
    request_id: RequestId
    policy_id: Identifier
    action: Action
    reason_code: ReasonCode
    original_body_version: BodyVersion
    original_grade: Grade | None = None
    effective_grade: Grade | None = None
    replacement_body_version: BodyVersion | None = None
    replacement_original_grade: Grade | None = None
    replacement_effective_grade: Grade | None = None


class DecisionOutcome(DecisionModel):
    response: DecisionResponse
    record: DecisionRecord
