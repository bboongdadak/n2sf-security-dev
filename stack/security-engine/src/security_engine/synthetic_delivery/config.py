"""Server-owned registration and independent finite combination policy."""

from pathlib import Path
from typing import Annotated, Literal, Self
from uuid import uuid4

from pydantic import Field, model_validator

from policy.decisions import DESTINATIONS
from schemas.decisions import Identifier
from security_engine.core.models import BaseSchema, ScopeKey
from security_engine.engines.classification import ClassificationPolicy
from security_engine.engines.classification.models import PolicyIdentifier

from .protocol import DESTINATION, MAX_CHAT_BYTES

DESTINATION_ID, SEND_GRANT = DESTINATIONS[DESTINATION]


class Registration(BaseSchema):
    name: PolicyIdentifier
    principal_id: Identifier
    session_prefix: PolicyIdentifier
    recipient_scope_id: PolicyIdentifier
    conversation_id: Identifier
    destination: Literal[DESTINATION]
    grants: frozenset[Literal["external_llm.send"]]

    def new_scope(self, organization_id: str) -> ScopeKey:
        instance = uuid4().hex
        return ScopeKey(
            organization_id=organization_id,
            principal_id=self.principal_id,
            session_id=f"{self.session_prefix}.{instance}",
            recipient_scope_id=f"{self.recipient_scope_id}.{instance}",
        )


class MaskApproval(BaseSchema):
    registration: PolicyIdentifier
    original_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    sensitive_rule: PolicyIdentifier
    target: Annotated[str, Field(min_length=4, max_length=128, repr=False)]
    replacement_source: PolicyIdentifier


class GraphIdentity(BaseSchema):
    """Explicit synthetic registry assertion for an independently approved source."""
    source_id: PolicyIdentifier
    entity_type: PolicyIdentifier
    mention: str = Field(min_length=1, max_length=128)
    registry_id: PolicyIdentifier


class GraphPolicy(BaseSchema):
    restricted_predicates: tuple[Literal["operating_schedule", "responsible_evaluation"], ...]
    identities: Annotated[tuple[GraphIdentity, ...], Field(max_length=64)] = ()
    required_claims: dict[PolicyIdentifier, Literal["operates", "scheduled_for", "responsible_for", "evaluation"]] = Field(default_factory=dict)
    synthetic_name_identity: bool = Field(default=False, exclude_if=lambda enabled: not enabled)

    @model_validator(mode="after")
    def unique_bindings(self) -> Self:
        keys = {(i.source_id, i.entity_type, i.mention) for i in self.identities}
        if self.synthetic_name_identity and (self.identities or self.required_claims):
            raise ValueError("do not mix fixture registry identities with synthetic name identity")
        if not self.restricted_predicates or len(keys) != len(self.identities):
            raise ValueError("invalid_graph_policy")
        return self


class ClosedPolicy(BaseSchema):
    policy_id: PolicyIdentifier
    version: PolicyIdentifier
    organization_id: Identifier
    denied_pairs: tuple[tuple[PolicyIdentifier, PolicyIdentifier], ...]
    public_source_ids: frozenset[PolicyIdentifier]
    original_masks: Annotated[tuple[MaskApproval, ...], Field(max_length=16)] = ()
    graph: GraphPolicy | None = None
    registrations: Annotated[tuple[Registration, ...], Field(min_length=1, max_length=8)]

    @model_validator(mode="after")
    def check_policy(self) -> Self:
        names = {record.name for record in self.registrations}
        pairs = {frozenset(pair) for pair in self.denied_pairs}
        forwarders = {record.name for record in self.registrations if SEND_GRANT in record.grants}
        mask_keys = {(rule.registration, rule.original_sha256) for rule in self.original_masks}
        if (
            len(mask_keys) != len(self.original_masks)
            or any(
                rule.registration not in forwarders
                or rule.replacement_source not in self.public_source_ids
                for rule in self.original_masks
            )
            or len(names) != len(self.registrations)
            # One listener is one ephemeral receiver. Its disclosures have one
            # sending history even when additional registrations may be denied.
            or sum(SEND_GRANT in record.grants for record in self.registrations) != 1
            or len(pairs) != len(self.denied_pairs)
            or any(len(pair) != 2 or not pair <= self.public_source_ids for pair in pairs)
            or (self.graph is not None and (
                not set(self.graph.required_claims) <= self.public_source_ids
                or any(i.source_id not in self.public_source_ids for i in self.graph.identities)
            ))
            or not self.public_source_ids
        ):
            raise ValueError("invalid_closed_synthetic_policy")
        return self

    def binds(self, classification: ClassificationPolicy) -> bool:
        return (
            self.organization_id == classification.organization_id
            and self.public_source_ids == {rule.rule_id for rule in (
                *classification.public_approvals, *classification.synthetic_public_types)}
            and bool(classification.synthetic_public_types) == bool(
                self.graph and self.graph.synthetic_name_identity)
            and (not classification.synthetic_public_types or (
                self.organization_id == "synthetic-local"
                and self.graph is not None
                and self.graph.restricted_predicates == ("operating_schedule",)
                and {rule.category for rule in classification.synthetic_public_types} == {"operation", "schedule", "compound"}
                and all(rule.rule_id == f"synthetic-type-{rule.category}"
                        for rule in classification.synthetic_public_types)
            ))
            and all(
                any(
                    rule.rule_id == mask.sensitive_rule and rule.grade == "S"
                    for rule in (*classification.statement_rules, *classification.raw_rules)
                )
                for mask in self.original_masks
            )
            and all(
                len(rule.text.encode("utf-8")) < MAX_CHAT_BYTES
                for rule in classification.public_approvals
            )
        )


def load_policy(path: Path) -> ClosedPolicy:
    return ClosedPolicy.model_validate_json(path.read_bytes())
