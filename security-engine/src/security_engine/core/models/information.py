from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from .base import BaseSchema, NonBlankStr, Utf8Str
from .context import SourceSpan
from .enums import LiteralDatatype, StatementCertainty, StatementOrigin, StatementPolarity

_LITERAL_TYPES = {
    LiteralDatatype.STRING: str,
    LiteralDatatype.INTEGER: int,
    LiteralDatatype.FLOAT: float,
    LiteralDatatype.BOOLEAN: bool,
}
_INTEGER_LIMIT = 10**4300


class Identifier(BaseSchema):
    namespace: NonBlankStr = Field(repr=False)
    value: NonBlankStr = Field(repr=False)
    issuer: NonBlankStr | None = Field(
        default=None, repr=False, exclude_if=lambda value: value is None
    )


class EntityMention(BaseSchema):
    mention_id: UUID
    entity_type: NonBlankStr = Field(repr=False)
    source_span: SourceSpan


class Entity(BaseSchema):
    entity_id: UUID
    entity_type: NonBlankStr = Field(repr=False)
    mention_ids: tuple[UUID, ...] = ()
    identifiers: tuple[Identifier, ...] = ()

    @model_validator(mode="after")
    def _validate_unique_mentions_and_identifiers(self) -> Self:
        if len(set(self.mention_ids)) != len(self.mention_ids):
            raise ValueError("entity mention IDs must be unique")
        keys = {
            (identifier.issuer, identifier.namespace, identifier.value)
            for identifier in self.identifiers
        }
        if len(keys) != len(self.identifiers):
            raise ValueError("entity identifiers must be unique by issuer, namespace, and value")
        return self


class EntityReference(BaseSchema):
    kind: Literal["entity"] = "entity"
    entity_id: UUID


class LiteralValue(BaseSchema):
    kind: Literal["literal"] = "literal"
    datatype: LiteralDatatype
    value: Utf8Str | int | float | bool = Field(repr=False)

    @field_validator("value", mode="before")
    @classmethod
    def _validate_scalar(cls, value: object) -> object:
        if type(value) not in _LITERAL_TYPES.values():
            raise ValueError("literal value must be a string, integer, float, or boolean")
        return value

    @model_validator(mode="after")
    def _validate_datatype(self) -> Self:
        if type(self.value) is not _LITERAL_TYPES[self.datatype]:
            raise ValueError("literal value must match its datatype")
        if type(self.value) is int and not -_INTEGER_LIMIT < self.value < _INTEGER_LIMIT:
            raise ValueError("integer literal must have at most 4300 decimal digits")
        return self


class Statement(BaseSchema):
    statement_id: UUID
    subject: EntityReference
    predicate: NonBlankStr = Field(repr=False)
    object: Annotated[EntityReference | LiteralValue, Field(discriminator="kind")]
    polarity: StatementPolarity
    certainty: StatementCertainty
    is_hypothetical: bool
    origin: StatementOrigin
    source_spans: tuple[SourceSpan, ...] = ()
    derived_from: tuple[UUID, ...] = ()

    @model_validator(mode="after")
    def _validate_evidence(self) -> Self:
        if self.origin is StatementOrigin.EXTRACTED:
            if not self.source_spans or self.derived_from:
                raise ValueError("extracted statements require source spans only")
        elif not self.derived_from or self.source_spans:
            raise ValueError("inferred statements require preceding statement IDs only")

        if len(set(self.source_spans)) != len(self.source_spans):
            raise ValueError("statement source spans must be unique")
        if len(set(self.derived_from)) != len(self.derived_from):
            raise ValueError("preceding statement IDs must be unique")
        if self.statement_id in self.derived_from:
            raise ValueError("statements cannot cite themselves")
        return self
