"""Declarative inference rule and snapshot-bound proof models."""

from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, model_validator

from security_engine.core.models import (
    BaseSchema,
    CoverageIssue,
    CoverageStatus,
    CrossInputEntityReference,
    IdentityIssue,
    IdentityLink,
    LiteralDatatype,
    LiteralValue,
    MentionEvidenceReference,
    SourceSpan,
)
from security_engine.core.models.base import NonBlankStr

from ._graph_models import GraphClaim, GraphIssue, GraphSource, KnowledgeGraphSnapshot


class LiteralConstraint(StrEnum):
    ANY = "any"
    NONBLANK = "nonblank"
    ISO_DATE = "iso_date"


class RuleVariable(BaseSchema):
    name: NonBlankStr
    entity_types: tuple[NonBlankStr, ...] = ()
    literal_types: tuple[LiteralDatatype, ...] = ()
    literal_constraint: LiteralConstraint = LiteralConstraint.ANY

    @model_validator(mode="after")
    def _typed_variable(self) -> Self:
        if bool(self.entity_types) == bool(self.literal_types):
            raise ValueError("declare either entity types or literal datatypes for each variable")
        if len(set(self.entity_types)) != len(self.entity_types) or len(
            set(self.literal_types)
        ) != len(self.literal_types):
            raise ValueError("variable types must be unique")
        if self.literal_constraint is LiteralConstraint.ISO_DATE and self.literal_types != (
            LiteralDatatype.STRING,
        ):
            raise ValueError("ISO dates require a string variable")
        if self.literal_constraint is LiteralConstraint.NONBLANK and (
            LiteralDatatype.STRING not in self.literal_types
        ):
            raise ValueError("a nonblank constraint requires a string datatype")
        return self


class RuleAtom(BaseSchema):
    predicate: NonBlankStr
    subject: NonBlankStr
    object: NonBlankStr


class InferenceRule(BaseSchema):
    rule_id: NonBlankStr
    version: NonBlankStr
    variables: Annotated[tuple[RuleVariable, ...], Field(min_length=2, max_length=6)]
    body: Annotated[tuple[RuleAtom, ...], Field(min_length=1, max_length=3)]
    head_predicate: NonBlankStr
    head_arguments: Annotated[tuple[NonBlankStr, ...], Field(min_length=2, max_length=3)]
    distinct_entities: Annotated[
        tuple[tuple[NonBlankStr, NonBlankStr], ...], Field(max_length=15)
    ] = ()
    require_known_validity: bool = False

    @model_validator(mode="after")
    def _range_restricted(self) -> Self:
        definitions = {var.name: var for var in self.variables}
        body_names = {name for atom in self.body for name in (atom.subject, atom.object)}
        if len(definitions) != len(self.variables) or body_names != definitions.keys():
            raise ValueError("each variable requires a unique, used body binding")
        if len(set(self.body)) != len(self.body):
            raise ValueError("duplicate body atoms are not supported")
        if not set(self.head_arguments) <= body_names:
            raise ValueError("head variables must occur in the body")
        if not definitions[self.head_arguments[0]].entity_types:
            raise ValueError("the first head argument must be an entity")
        if any(not definitions[atom.subject].entity_types for atom in self.body):
            raise ValueError("body subjects must be entity variables")
        if sum(bool(definitions[atom.object].entity_types) for atom in self.body) > 2:
            raise ValueError("at most two entity relationship premises are supported")
        connected = {self.body[0].subject, self.body[0].object}
        remaining = list(self.body[1:])
        while remaining:
            linked = [atom for atom in remaining if {atom.subject, atom.object} & connected]
            if not linked:
                raise ValueError("rule premises must share variables in a connected join")
            for atom in linked:
                remaining.remove(atom)
                connected.update((atom.subject, atom.object))
        for left, right in self.distinct_entities:
            if left == right or any(
                name not in definitions or not definitions[name].entity_types
                for name in (left, right)
            ):
                raise ValueError("distinctness requires different entity variables")
        return self


class RuleRegistry(BaseSchema):
    version: NonBlankStr
    rules: Annotated[tuple[InferenceRule, ...], Field(max_length=64)] = ()

    @model_validator(mode="after")
    def _single_stratum(self) -> Self:
        if len({rule.rule_id for rule in self.rules}) != len(self.rules):
            raise ValueError("rule IDs must be unique")
        produced = {rule.head_predicate for rule in self.rules}
        consumed = {atom.predicate for rule in self.rules for atom in rule.body}
        if produced & consumed:
            raise ValueError("rule outputs cannot serve as rule premises")
        if any(rule.rule_id == "verified_reattribution" for rule in self.rules):
            raise ValueError("the reattribution rule ID is reserved")
        return self


class InferenceLimits(BaseSchema):
    max_work_items: Annotated[int, Field(gt=0)] = 100_000
    max_conclusions: Annotated[int, Field(gt=0)] = 200
    max_proofs_per_conclusion: Annotated[int, Field(gt=0)] = 4
    max_unresolved_joins: Annotated[int, Field(ge=0, le=2)] = 2


class InferenceIssue(StrEnum):
    STALE_SNAPSHOT = "stale_snapshot"
    GRAPH_UNAVAILABLE = "graph_unavailable"
    CURRENT_REQUIRED = "current_required"
    WORK_LIMIT = "work_limit"
    CONCLUSION_LIMIT = "conclusion_limit"
    PROOF_LIMIT = "proof_limit"
    IDENTITY_UNRESOLVED = "identity_unresolved"
    IDENTITY_LIMIT = "identity_limit"
    IDENTITY_INCONSISTENT = "identity_inconsistent"
    DISTINCTNESS_UNVERIFIED = "distinctness_unverified"
    CONFLICTING_CLAIMS = "conflicting_claims"
    VALIDITY_UNKNOWN = "validity_unknown"
    VALIDITY_CONFLICT = "validity_conflict"
    VALIDITY_UNAVAILABLE = "validity_unavailable"


class InferenceNovelty(StrEnum):
    NEW_COMBINATION = "new_combination"
    HISTORY = "history"
    CURRENT = "current"
    BOTH = "both"
    UNDETERMINED = "undetermined"


class ClaimValidity(BaseSchema):
    """Trusted explicit validity of one original claim, independent of observation time."""

    source: GraphSource = Field(repr=False)
    statement_id: UUID
    source_span: SourceSpan = Field(repr=False)
    valid_from: AwareDatetime
    valid_until: AwareDatetime

    @model_validator(mode="after")
    def _valid_interval(self) -> Self:
        if self.valid_from >= self.valid_until:
            raise ValueError("validity must be a nonempty half-open interval")
        if self.source.analysis_id is None or self.source_span.input_id != self.source.input_id:
            raise ValueError("validity must refer to the same original analysis")
        return self


class InferenceArgument(BaseSchema):
    entity: CrossInputEntityReference | None = None
    literal: LiteralValue | None = None
    alias: NonBlankStr | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _one_argument(self) -> Self:
        if (self.entity is None) == (self.literal is None):
            raise ValueError("an argument must be either an entity or a typed literal")
        if self.alias is not None and self.entity is None:
            raise ValueError("only entities may have aliases")
        return self


class InferenceConclusion(BaseSchema):
    predicate: NonBlankStr
    arguments: tuple[InferenceArgument, ...] = Field(repr=False)
    novelty: InferenceNovelty
    proof_roots: tuple[int, ...]
    proof_alignment: tuple[tuple[int, ...], ...] = ()
    history_roots: tuple[int, ...] = ()
    current_roots: tuple[int, ...] = ()
    history_alignment: tuple[int, ...] = ()
    current_alignment: tuple[int, ...] = ()
    valid_from: AwareDatetime | None = None
    valid_until: AwareDatetime | None = None


class ProofNode(BaseSchema):
    node_id: int
    children: tuple[int, ...] = ()
    claim: GraphClaim | None = Field(default=None, repr=False)
    identity_link: IdentityLink | None = Field(default=None, repr=False)
    identity_role: Literal["premise", "refutation", "distinctness", "alignment"] | None = None
    mention: MentionEvidenceReference | None = Field(default=None, repr=False)
    validity: ClaimValidity | None = Field(default=None, repr=False)
    rule_id: NonBlankStr | None = None
    rule_version: NonBlankStr | None = None
    predicate: NonBlankStr | None = None
    arguments: tuple[InferenceArgument, ...] = Field(default=(), repr=False)
    distinct_entities: tuple[tuple[CrossInputEntityReference, CrossInputEntityReference], ...] = (
        Field(default=(), repr=False)
    )

    @model_validator(mode="after")
    def _well_formed(self) -> Self:
        payloads = (self.claim, self.identity_link, self.mention, self.validity, self.rule_id)
        if sum(item is not None for item in payloads) != 1:
            raise ValueError("each proof node needs exactly one payload")
        if (self.identity_role is None) != (self.identity_link is None):
            raise ValueError("each identity leaf requires its role in the proof")
        if self.rule_id is not None:
            if not self.children or self.rule_version is None or self.predicate is None:
                raise ValueError("rule applications require children, version and predicate")
        elif (
            self.children
            or self.rule_version is not None
            or self.predicate
            or self.arguments
            or self.distinct_entities
        ):
            raise ValueError("proof leaves cannot have children or a rule version")
        if len(set(self.children)) != len(self.children) or any(
            child < 0 or child >= self.node_id for child in self.children
        ):
            raise ValueError("children must be unique preceding proof nodes")
        return self


class ProofDAG(BaseSchema):
    nodes: tuple[ProofNode, ...] = Field(default=(), repr=False)

    @model_validator(mode="after")
    def _contiguous(self) -> Self:
        if any(index != node.node_id for index, node in enumerate(self.nodes)):
            raise ValueError("proof node IDs must be contiguous")
        return self


class InferenceResult(BaseSchema):
    snapshot: KnowledgeGraphSnapshot = Field(repr=False)
    registry_version: NonBlankStr
    coverage: CoverageStatus
    coverage_issues: tuple[CoverageIssue, ...] = ()
    graph_issues: tuple[GraphIssue, ...] = ()
    identity_issues: tuple[IdentityIssue, ...] = ()
    issues: tuple[InferenceIssue, ...] = ()
    history: tuple[InferenceConclusion, ...] = Field(default=(), repr=False)
    current: tuple[InferenceConclusion, ...] = Field(default=(), repr=False)
    confirmed: tuple[InferenceConclusion, ...] = Field(default=(), repr=False)
    potential: tuple[InferenceConclusion, ...] = Field(default=(), repr=False)
    rejected: tuple[InferenceConclusion, ...] = Field(default=(), repr=False)
    proof: ProofDAG = Field(default_factory=ProofDAG, repr=False)
    work_items: Annotated[int, Field(ge=0)] = 0

    @model_validator(mode="after")
    def _known_roots(self) -> Self:
        if any(
            not item.proof_roots
            or any(
                index < 0 or index >= len(self.proof.nodes)
                for index in (
                    *item.proof_roots,
                    *item.history_roots,
                    *item.current_roots,
                    *item.history_alignment,
                    *item.current_alignment,
                    *(index for links in item.proof_alignment for index in links),
                )
            )
            for group in (self.history, self.current, self.confirmed, self.potential, self.rejected)
            for item in group
        ):
            raise ValueError("conclusions must reference known proof roots")
        return self
