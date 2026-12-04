"""The extraction generation schema and candidate-level validation."""

import json
from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import Field, GetJsonSchemaHandler
from pydantic.json_schema import JsonSchemaValue
from pydantic_core import CoreSchema

from security_engine.core.models.base import BaseSchema, NonBlankStr
from security_engine.core.models.enums import StatementCertainty, StatementPolarity

from .vocabulary import EntityType, Predicate, RELATIONS

Term = Annotated[NonBlankStr, Field(max_length=200)]
Label = Annotated[NonBlankStr, Field(max_length=40)]
Offset = Annotated[int, Field(ge=0, le=4096)]
MAX_ENTITIES = 48
MAX_CLAIMS_PER_COLLECTION = 24
CandidateCollection = Literal["entities", "attributes", "relations"]


class RawEntity(BaseSchema):
    name: Term = Field(repr=False)
    type: Label = Field(repr=False, json_schema_extra={"enum": [item.value for item in EntityType]})
    start: Offset | None = None


class RawClaim(BaseSchema):
    subject: Term = Field(repr=False)
    predicate: Label = Field(repr=False)
    evidence: Annotated[NonBlankStr, Field(max_length=1600)] = Field(repr=False)
    start: Offset | None = None
    polarity: StatementPolarity
    certainty: StatementCertainty
    is_hypothetical: bool


class RawAttribute(RawClaim):
    predicate: Label = Field(repr=False, json_schema_extra={"enum": [p.value for p in Predicate if p not in RELATIONS]})
    value: Term = Field(repr=False)


class RawRelation(RawClaim):
    predicate: Label = Field(repr=False, json_schema_extra={"enum": [p.value for p in Predicate if p in RELATIONS]})
    object: Term = Field(repr=False)


class RawExtraction(BaseSchema):
    entities: Annotated[tuple[RawEntity, ...], Field(max_length=MAX_ENTITIES)]
    attributes: Annotated[tuple[RawAttribute, ...], Field(max_length=MAX_CLAIMS_PER_COLLECTION)]
    relations: Annotated[tuple[RawRelation, ...], Field(max_length=MAX_CLAIMS_PER_COLLECTION)]


@dataclass(frozen=True)
class InvalidCandidate:
    collection: CandidateCollection
    index: int


def _validate_candidates[CandidateT: BaseSchema](
    candidates: tuple[object, ...],
    model: type[CandidateT],
    collection: CandidateCollection,
    invalid: list[InvalidCandidate],
) -> tuple[CandidateT, ...]:
    valid = []
    for index, candidate in enumerate(candidates):
        try:
            # JSON mode applies the same strict enum and scalar rules as RawExtraction.
            content = json.dumps(candidate, allow_nan=False)
            valid.append(model.model_validate_json(content, strict=True, extra="forbid"))
        except (TypeError, ValueError, RecursionError):
            invalid.append(InvalidCandidate(collection, index))
    return tuple(valid)


class RawExtractionEnvelope(BaseSchema):
    """Validate the three arrays before checking their untrusted items separately."""

    entities: Annotated[tuple[object, ...], Field(max_length=MAX_ENTITIES, repr=False)]
    attributes: Annotated[
        tuple[object, ...], Field(max_length=MAX_CLAIMS_PER_COLLECTION, repr=False)
    ]
    relations: Annotated[
        tuple[object, ...], Field(max_length=MAX_CLAIMS_PER_COLLECTION, repr=False)
    ]

    @classmethod
    def __get_pydantic_json_schema__(
        cls, _core_schema: CoreSchema, handler: GetJsonSchemaHandler
    ) -> JsonSchemaValue:
        # Ollama still receives the complete, typed generation schema.
        return handler(RawExtraction.__pydantic_core_schema__)

    def validate_candidates(self) -> tuple[RawExtraction, tuple[InvalidCandidate, ...]]:
        invalid: list[InvalidCandidate] = []
        validated = RawExtraction(
            entities=_validate_candidates(self.entities, RawEntity, "entities", invalid),
            attributes=_validate_candidates(self.attributes, RawAttribute, "attributes", invalid),
            relations=_validate_candidates(self.relations, RawRelation, "relations", invalid),
        )
        return validated, tuple(invalid)
