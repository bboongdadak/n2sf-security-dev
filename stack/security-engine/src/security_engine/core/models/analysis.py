from graphlib import CycleError, TopologicalSorter
from typing import Literal, Self
from uuid import UUID

from pydantic import model_validator

from .base import BaseSchema, NonBlankStr
from .context import InputData, SourceSpan
from .enums import AnalysisIssueCode, AnalysisStatus
from .information import Entity, EntityMention, EntityReference, Statement


class AnalysisMetadata(BaseSchema):
    analysis_id: UUID
    analyzer: NonBlankStr
    analyzer_version: NonBlankStr | None = None


class AnalysisResult(BaseSchema):
    schema_version: Literal["1.0"] = "1.0"
    input: InputData
    metadata: AnalysisMetadata
    status: AnalysisStatus
    issues: tuple[AnalysisIssueCode, ...] = ()
    mentions: tuple[EntityMention, ...] = ()
    entities: tuple[Entity, ...] = ()
    statements: tuple[Statement, ...] = ()

    @model_validator(mode="after")
    def _validate_result(self) -> Self:
        self._validate_status()
        self._validate_mentions()
        self._validate_statements()
        return self

    def _validate_status(self) -> None:
        if len(set(self.issues)) != len(self.issues):
            raise ValueError("analysis issues must be unique")

        has_artifacts = any((self.mentions, self.entities, self.statements))
        if self.status is AnalysisStatus.SUCCESS:
            if self.issues:
                raise ValueError("successful analysis cannot have issues")
        elif self.status is AnalysisStatus.PARTIAL:
            if not self.issues or not has_artifacts:
                raise ValueError("partial analysis requires issues and analysis artifacts")
        elif not self.issues or has_artifacts:
            raise ValueError("failed analysis requires issues and no analysis artifacts")

    def _validate_mentions(self) -> None:
        mention_ids = {mention.mention_id for mention in self.mentions}
        if len(mention_ids) != len(self.mentions):
            raise ValueError("analysis mention IDs must be unique")

        for mention in self.mentions:
            self._validate_span(mention.source_span)

        linked_mentions: set[UUID] = set()
        for entity in self.entities:
            for mention_id in entity.mention_ids:
                if mention_id not in mention_ids:
                    raise ValueError("entity refers to a missing mention")
                if mention_id in linked_mentions:
                    raise ValueError("a mention can be linked to at most one entity")
                linked_mentions.add(mention_id)

    def _validate_statements(self) -> None:
        entity_ids = {entity.entity_id for entity in self.entities}
        if len(entity_ids) != len(self.entities):
            raise ValueError("analysis entity IDs must be unique")

        dependencies = {
            statement.statement_id: statement.derived_from for statement in self.statements
        }
        if len(dependencies) != len(self.statements):
            raise ValueError("analysis statement IDs must be unique")

        for statement in self.statements:
            if statement.subject.entity_id not in entity_ids:
                raise ValueError("statement subject refers to a missing entity")
            if isinstance(statement.object, EntityReference):
                if statement.object.entity_id not in entity_ids:
                    raise ValueError("statement object refers to a missing entity")
            for span in statement.source_spans:
                self._validate_span(span)
            if any(source_id not in dependencies for source_id in statement.derived_from):
                raise ValueError("statement refers to a missing preceding statement")

        # In an acyclic graph, each nonempty chain of predecessors reaches an extracted root.
        try:
            TopologicalSorter(dependencies).prepare()
        except CycleError:
            raise ValueError("statement derivation must be acyclic") from None

    def _validate_span(self, span: SourceSpan) -> None:
        if span.input_id != self.input.input_id:
            raise ValueError("source span must refer to the analyzed input")
        if span.end > len(self.input.text):
            raise ValueError("source span exceeds the analyzed text length")
