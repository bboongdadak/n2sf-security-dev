"""Structurally checked, untrusted LLM output."""

from typing import Annotated

from pydantic import Field

from security_engine.core.models.base import BaseSchema, NonBlankStr
from security_engine.core.models.enums import StatementCertainty, StatementPolarity

Term = Annotated[NonBlankStr, Field(max_length=200)]
Label = Annotated[NonBlankStr, Field(max_length=40)]
Offset = Annotated[int, Field(ge=0, le=4096)]


class RawEntity(BaseSchema):
    name: Term = Field(repr=False)
    type: Label = Field(repr=False)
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
    value: Term = Field(repr=False)


class RawRelation(RawClaim):
    object: Term = Field(repr=False)


class RawExtraction(BaseSchema):
    entities: Annotated[tuple[RawEntity, ...], Field(max_length=48)]
    attributes: Annotated[tuple[RawAttribute, ...], Field(max_length=24)]
    relations: Annotated[tuple[RawRelation, ...], Field(max_length=24)]
