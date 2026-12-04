"""Reconstruct the frozen pilot's authorized inputs through the engine's public APIs."""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from uuid import NAMESPACE_URL, UUID, uuid5

from pydantic import BaseModel

from security_engine.core.llm import LLMRequest, LLMResponse
from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    CrossInputEntityReference,
    Entity,
    EntityEvidenceKind,
    EntityMention,
    EntityReference,
    ExposureEvent,
    ExposureState,
    IdentifierNamespace,
    IdentityAuthoritySnapshot,
    IdentityLinkStatus,
    InputContext,
    InputData,
    InputDirection,
    LiteralValue,
    PendingExposure,
    ScopeKey,
    SourceSpan,
    Statement,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
    VerifiedIdentifier,
)
from security_engine.engines.aggregation import (
    ClaimValidity,
    GraphLimits,
    GraphSource,
    HybridInferenceEngine,
    HybridInferenceResult,
    InferenceLimits,
    KnowledgeGraphRetriever,
    SemanticLimits,
)
from security_engine.engines.aggregation.risk import models as risk
from security_engine.engines.aggregation.risk.engine import ProofDescriptor, RiskEngine
from security_engine.engines.aggregation.risk.ledger import (
    EvidenceValue,
    ExtentAttestation,
    InMemorySyntheticLedger,
    IssuerCredential,
    LedgerRecord,
    RouteMapping,
    selected_content_digest,
)
from security_engine.engines.aggregation.risk.synthetic import synthetic_policy
from security_engine.storage import InMemoryEvidenceStore

DATASET_ID = "phase673-fixed-pilot"
DATASET_VERSION = "1.0.0"
INPUT_SCHEMA_VERSION = 1
INPUT_SHA256 = "3933b721c03aa8d301f0bea94140c5551112feeb41d12d20e274b45f580893db"
GRAPH_LIMITS = GraphLimits()
RULE_LIMITS = InferenceLimits()
SEMANTIC_LIMITS = SemanticLimits(max_calls=0)


class PilotError(ValueError):
    """An error code safe to print without exposing input values."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise PilotError(code)


def load_inputs(path: Path) -> dict:
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == INPUT_SHA256, "input_hash_mismatch")
    data = json.loads(raw)
    require(
        (data["dataset_id"], data["dataset_version"], data["schema_version"], data["document_type"])
        == (DATASET_ID, DATASET_VERSION, INPUT_SCHEMA_VERSION, "fixed_inputs"),
        "input_version_mismatch",
    )
    return data


def approved_policy(authored: dict) -> risk.InstitutionPolicySnapshot:
    """Verify the authored policy projection against the registered candidate."""
    policy = synthetic_policy()
    business = risk.BusinessFunction.model_validate(authored["business"])
    boundary = risk.RecipientBoundary(
        scope=ScopeKey.model_validate(authored["scope"]),
        route=risk.VersionReference.model_validate(authored["route"]),
    )
    require(
        policy.policy
        == risk.VersionReference(identifier=authored["profile"], version=authored["version"])
        and policy.scope == boundary.policy_scope(business)
        and policy.classification_policies
        == (risk.VersionReference.model_validate(authored["classification_policy"]),)
        and policy.validity
        == risk.ValidityWindow.model_validate_json(json.dumps(authored["validity"]))
        and policy.observation_seconds == authored["observation_seconds"]
        and policy.retention_seconds == authored["retention_seconds"]
        and policy.synthesis == authored["synthesis"]
        and policy.limits == risk.PolicyLimits.model_validate(authored["limits"])
        and authored["policy_issuer_id"] != authored["independent_approver_id"],
        "policy_projection_mismatch",
    )
    return policy


def stable_id(case_id: str, kind: str, alias: str) -> UUID:
    return uuid5(NAMESPACE_URL, f"urn:n2sf:{DATASET_ID}:{DATASET_VERSION}:{case_id}:{kind}:{alias}")


def checked_span(source: InputData, coordinates: list[int], expected: str) -> SourceSpan:
    start, end = coordinates
    span = SourceSpan(input_id=source.input_id, start=start, end=end)
    require(end <= len(source.text) and source.text[start:end] == expected, "source_span_mismatch")
    return span


def classification_basis(authored: dict) -> risk.ClassificationBasis:
    return risk.ClassificationBasis(
        official=risk.OfficialBasisReference(
            provision=risk.OfficialProvision(authored["official_provision"])
        ),
        institution_criterion=authored["institution_criterion"],
        decision_id=authored["decision_id"],
    )


@dataclass(slots=True)
class StagedEvent:
    pending: PendingExposure
    source: GraphSource
    occurrence: risk.ExposureOccurrence
    asset: risk.AssetReference


class NoModel:
    async def generate[OutputT: BaseModel](
        self, request: LLMRequest, response_model: type[OutputT]
    ) -> LLMResponse[OutputT]:
        raise PilotError("model_call_forbidden")

    async def aclose(self) -> None:
        pass


@dataclass(slots=True)
class CaseEvidence:
    authored: dict = field(repr=False)
    defaults: dict
    boundary: risk.RecipientBoundary
    business: risk.BusinessFunction
    policy: risk.InstitutionPolicySnapshot
    now: datetime
    store: InMemoryEvidenceStore
    ledger: InMemorySyntheticLedger
    credentials: dict[risk.AuthorityRole, IssuerCredential] = field(repr=False)
    policy_ref: risk.LedgerReference
    references: dict[risk.LedgerReference, str] = field(default_factory=dict)
    events: dict[str, StagedEvent] = field(default_factory=dict)
    extents: dict[str, risk.ExtentBinding] = field(default_factory=dict)
    assertions: dict[str, VerifiedIdentifier] = field(default_factory=dict)
    validity: list[ClaimValidity] = field(default_factory=list)
    proofs: dict[str, ProofDescriptor] = field(default_factory=dict)
    diagnostics: list[dict] = field(default_factory=list)

    @property
    def current(self) -> PendingExposure:
        return self.events[self.authored["assessment_event_id"]].pending

    def uid(self, kind: str, alias: str) -> UUID:
        return stable_id(self.authored["case_id"], kind, alias)

    def register(self, alias: str, record: LedgerRecord) -> risk.LedgerReference:
        reference = record.issuance.reference
        require(alias not in self.references.values(), "duplicate_evidence_id")
        self.references[reference] = alias
        return reference

    def issue(self, alias: str, role: risk.AuthorityRole, value: EvidenceValue) -> None:
        self.register(alias, self.ledger.issue(self.credentials[role], value))

    def stage(self, event: dict) -> None:
        event_id = event["event_id"]
        observed = datetime.fromisoformat(event["observed_at"])
        historical = event["role"] == "H"
        scope = self.boundary.scope
        source = InputData(
            input_id=self.uid("input", event["input_id"]),
            context=InputContext(
                request_id=self.uid("request", event["operation_id"]),
                direction=InputDirection.INPUT,
                **scope.model_dump(exclude={"recipient_scope_id"}),
                destination_id=self.boundary.route.identifier,
                received_at=observed,
            ),
            text=event["text"],
        )
        asset = risk.AssetReference(
            asset=risk.VersionReference(
                identifier=event["asset"]["id"], version=event["asset"]["version"]
            ),
            content_digest=risk.text_digest(source.text),
        )
        require(asset.content_digest == event["asset"]["content_sha256"], "asset_hash_mismatch")
        mentions: dict[UUID, EntityMention] = {}
        entities: dict[str, Entity] = {}
        statements = []
        for claim in event["claims"]:
            for entity in claim["entities"]:
                alias = entity["entity_id"]
                span = checked_span(source, entity["span"], entity["text"])
                mention_id = self.uid("mention", f"{alias}/{span.start}/{span.end}")
                mentions[mention_id] = EntityMention(
                    mention_id=mention_id, entity_type=entity["type"], source_span=span
                )
                previous = entities.get(alias)
                require(
                    previous is None or previous.entity_type == entity["type"],
                    "entity_type_conflict",
                )
                mention_ids = () if previous is None else previous.mention_ids
                entities[alias] = Entity(
                    entity_id=self.uid("entity", alias),
                    entity_type=entity["type"],
                    mention_ids=tuple(dict.fromkeys((*mention_ids, mention_id))),
                )
            obj = claim["object"]
            statements.append(
                Statement(
                    statement_id=self.uid("statement", claim["statement_id"]),
                    subject=EntityReference(
                        entity_id=entities[claim["subject_entity_id"]].entity_id
                    ),
                    predicate=claim["predicate"],
                    object=(
                        EntityReference(entity_id=entities[obj["entity_id"]].entity_id)
                        if "entity_id" in obj
                        else LiteralValue.model_validate_json(json.dumps(obj))
                    ),
                    polarity=StatementPolarity.POSITIVE,
                    certainty=StatementCertainty.CERTAIN,
                    is_hypothetical=False,
                    origin=StatementOrigin.EXTRACTED,
                    source_spans=(checked_span(source, claim["span"], claim["quote"]),),
                )
            )
        analysis_id = self.uid("analysis", event["analysis_id"])
        analysis = AnalysisResult(
            input=source,
            metadata=AnalysisMetadata(analysis_id=analysis_id, analyzer="phase673-fixed"),
            status=AnalysisStatus.SUCCESS,
            mentions=tuple(mentions.values()),
            entities=tuple(entities.values()),
            statements=tuple(statements),
        )
        pending = PendingExposure(
            input=source,
            analysis=analysis,
            scope=scope,
            observed_at=observed,
            operation_id=self.uid("operation", event["operation_id"]),
            event_id=self.uid("stage_event" if historical else "event", event_id),
        )
        receipt = self.store.stage(pending)
        if historical:
            delivery = event["delivery"]
            confirmed = datetime.fromisoformat(delivery["confirmed_at"])
            require(delivery["route_ref"] == "policy.route", "unauthorized_delivery_route")
            require(observed <= confirmed <= self.now, "delivery_time_mismatch")
            token = self.store.snapshot(scope).token
            require(token is not None, "history_snapshot_missing")
            reservation = self.store.reserve(scope, pending.operation_id, token)
            receipt = self.store.record(
                ExposureEvent(
                    scope=scope,
                    operation_id=pending.operation_id,
                    event_id=self.uid("event", event_id),
                    observed_at=confirmed,
                    state=ExposureState.SENT_CONFIRMED,
                    actual_scope=scope,
                    actual_input=source,
                    actual_analysis=analysis,
                ),
                reservation,
            )
        graph_source = GraphSource(
            scope=scope,
            operation_id=receipt.operation_id,
            event_id=receipt.event_id,
            input_id=source.input_id,
            analysis_id=analysis_id,
            kind=EntityEvidenceKind.CONFIRMED if historical else EntityEvidenceKind.PENDING,
            observed_at=receipt.observed_at,
            sequence=receipt.sequence if historical else None,
            analysis_status=analysis.status,
        )
        occurrence = risk.ExposureOccurrence(
            kind=risk.OccurrenceKind.CONFIRMED if historical else risk.OccurrenceKind.CURRENT,
            **graph_source.model_dump(
                include={"scope", "operation_id", "event_id", "input_id", "analysis_id"}
            ),
        )
        self.events[event_id] = StagedEvent(pending, graph_source, occurrence, asset)

    def bind(self, record: dict, event: StagedEvent, statement: Statement | None) -> None:
        spans = statement.source_spans if statement is not None else ()
        extent = risk.InformationExtent(
            asset=event.asset,
            kind=risk.ExtentKind.CLAIM if statement is not None else risk.ExtentKind.WHOLE,
            content_digest=(
                selected_content_digest(event.pending.input, spans)
                if spans
                else event.asset.content_digest
            ),
            statement_id=statement.statement_id if statement is not None else None,
            spans=spans,
        )
        binding = risk.ExtentBinding(extent=extent, occurrence=event.occurrence)
        self.register(
            record["id"],
            self.ledger.bind_extent(
                self.credentials[risk.AuthorityRole.BIND_EXTENT],
                ExtentAttestation(
                    scope=self.policy.scope, binding=binding, validity=self.policy.validity
                ),
                pending=event.pending
                if event.occurrence.kind is risk.OccurrenceKind.CURRENT
                else None,
            ),
        )
        self.extents[record["extent_id"]] = binding
        if statement is not None:
            self.validity.append(
                ClaimValidity(
                    source=event.source,
                    statement_id=statement.statement_id,
                    source_span=spans[0],
                    valid_from=self.policy.validity.starts_at,
                    valid_until=self.policy.validity.ends_at,
                )
            )

    def entity_ref(self, event: StagedEvent, entity_id: str) -> CrossInputEntityReference:
        return CrossInputEntityReference(
            **event.source.model_dump(
                include={"scope", "operation_id", "input_id", "analysis_id", "kind"}
            ),
            entity_id=self.uid("entity", entity_id),
        )

    def issue_base_evidence(self) -> IdentityAuthoritySnapshot:
        evidence = self.authored["authorized_evidence"]
        selectors = {}
        for authored_event in self.authored["events"]:
            event = self.events[authored_event["event_id"]]
            selectors[authored_event["whole_extent_id"]] = (event, None)
            for claim, statement in zip(
                authored_event["claims"], event.pending.analysis.statements, strict=True
            ):
                selectors[claim["extent_id"]] = (event, statement)
        require(
            len(selectors) == sum(1 + len(event["claims"]) for event in self.authored["events"]),
            "duplicate_extent_id",
        )
        for record in evidence["extent_bindings"]:
            extent_id = record["extent_id"]
            require(extent_id not in self.extents, "duplicate_extent_binding")
            self.bind(record, *selectors[extent_id])
        for record in evidence["classifications"]:
            binding = self.extents[record["extent_id"]]
            self.issue(
                record["id"],
                risk.AuthorityRole.CLASSIFY,
                risk.ClassificationEvidence(
                    extent=binding.extent,
                    occurrence=binding.occurrence,
                    scope=self.policy.scope,
                    lineage_id=self.uid("classification_lineage", record["id"]),
                    revision=1,
                    grade=risk.SecurityGrade(record["grade"]),
                    basis=classification_basis(record["basis"]),
                    classification_policy=self.policy.classification_policies[0],
                    validity=self.policy.validity,
                ),
            )
        namespace = IdentifierNamespace(
            issuer=self.defaults["identity_issuer"], namespace=self.defaults["identity_namespace"]
        )
        for record in evidence["identity_assertions"]:
            event, statement = selectors[record["extent_id"]]
            entity_ref = self.entity_ref(event, record["entity_id"])
            span = checked_span(event.pending.input, record["source_span"], record["value"])
            entity_ids = {statement.subject.entity_id} if statement else set()
            if statement and isinstance(statement.object, EntityReference):
                entity_ids.add(statement.object.entity_id)
            analysis = event.pending.analysis
            require(
                event is self.events[record["event_id"]]
                and record["extent_id"] in self.extents
                and entity_ref.entity_id in entity_ids
                and any(
                    mention.source_span.start <= span.start < span.end <= mention.source_span.end
                    and mention.mention_id in entity.mention_ids
                    for entity in analysis.entities
                    if entity.entity_id == entity_ref.entity_id
                    for mention in analysis.mentions
                ),
                "unauthorized_identity_endpoint",
            )
            self.assertions[record["id"]] = VerifiedIdentifier(
                **namespace.model_dump(),
                assertion_id=self.uid("identity_assertion", record["id"]),
                entity=entity_ref,
                value=record["value"],
            )
        for record in evidence["access"]:
            self.issue_access(record, selectors)
        return IdentityAuthoritySnapshot(
            scope=self.boundary.scope,
            revision=self.uid("identity_revision", self.authored["assessment_event_id"]),
            namespaces=(namespace,),
            assertions=tuple(self.assertions.values()),
        )

    def issue_access(self, record: dict, selectors: dict) -> None:
        extent_id = record["extent_id"]
        binding = self.extents[extent_id]
        kind = risk.AccessKind(record["kind"])
        visibility = risk.AccessVisibility(record["visibility"])
        assertion_id = record.get("identity_assertion_id")
        require(
            (assertion_id is not None) == (kind is risk.AccessKind.JOIN_KEY),
            "access_key_shape_mismatch",
        )
        assertion = self.assertions[assertion_id] if assertion_id is not None else None
        if assertion is not None:
            require(
                any(
                    row["id"] == assertion_id and row["extent_id"] == extent_id
                    for row in self.authored["authorized_evidence"]["identity_assertions"]
                )
                and assertion.entity.operation_id == selectors[extent_id][0].pending.operation_id,
                "unauthorized_join_key",
            )
        means = ()
        if assertion is not None and visibility is risk.AccessVisibility.AVAILABLE:
            means = (
                risk.recipient_join_key(assertion.issuer, assertion.namespace, assertion.value),
            )
        self.issue(
            record["id"],
            risk.AuthorityRole.ATTEST_ACCESS,
            risk.RecipientAccessEvidence(
                business=self.business,
                boundary=self.boundary,
                extent=binding.extent,
                occurrence=binding.occurrence,
                kind=kind,
                visibility=visibility,
                means=means,
                source=record["source_record"],
                observed_at=datetime.fromisoformat(self.defaults["access_observed_at"]),
                validity=self.policy.validity,
                freshness_seconds=self.defaults["access_freshness_seconds"],
                join_entity=assertion.entity if assertion is not None else None,
            ),
        )

    def validate_authorizations(self) -> None:
        authored = self.authored
        evidence = authored["authorized_evidence"]
        ids = [row["id"] for rows in evidence.values() for row in rows]
        require(
            len(ids) == len(set(ids)) and not set(ids) & set(self.references.values()),
            "duplicate_evidence_id",
        )
        descriptors = {row["id"]: row for row in authored["proof_descriptors"]}
        targets = {row["id"]: row for row in authored["targets"]}
        require(len(descriptors) == len(authored["proof_descriptors"]), "duplicate_proof_id")
        require(len(targets) == len(authored["targets"]), "duplicate_target_id")
        authorized_extents = {row["extent_id"] for row in evidence["extent_bindings"]}
        for target in targets.values():
            proof_ids = target["proof_ids"]
            require(
                bool(proof_ids)
                and len(proof_ids) == len(set(proof_ids))
                and set(proof_ids) <= descriptors.keys(),
                "unauthorized_target_proof",
            )
            if target["kind"] == "linked_extent":
                require(
                    target["baseline"] == "extent_classification"
                    and target["extent_id"] in authorized_extents
                    and all(
                        target["extent_id"] in descriptors[pid]["premises"] for pid in proof_ids
                    ),
                    "unauthorized_linked_target",
                )
            else:
                require(
                    target["kind"] == "combination_output"
                    and "extent_id" not in target
                    and target["baseline"]
                    == "shared_participant_classification_or_higher_existing_output",
                    "invalid_combination_target",
                )
        for row in evidence["target_criteria"]:
            target = targets[row["target_id"]]
            purpose = risk.TargetCriterionPurpose(row["purpose"])
            require(row["proof_id"] in target["proof_ids"], "unauthorized_target_criterion")
            policy_ref = row.get("classification_policy_ref")
            require(
                (purpose is risk.TargetCriterionPurpose.QUALIFICATION and policy_ref is None)
                or (
                    purpose is risk.TargetCriterionPurpose.EXISTING_CLASSIFICATION
                    and target["kind"] == "combination_output"
                    and policy_ref == "policy.classification_policy"
                ),
                "criterion_purpose_mismatch",
            )
            basis = classification_basis(row["basis"])
            require(
                any(
                    basis.official == criterion.official
                    and basis.institution_criterion == criterion.criterion_id
                    for criterion in self.policy.criteria
                ),
                "criterion_outside_policy",
            )
        for row in evidence["impact"]:
            require(
                (
                    "individual" in row
                    and "combined" not in row
                    and row["individual"] in authorized_extents
                )
                or (
                    "combined" in row and "individual" not in row and row["combined"] in descriptors
                ),
                "unauthorized_impact_subject",
            )
        for omission in authored["evidence_omissions"]:
            if omission["record_type"] == "classification":
                require(omission["extent_id"] in authorized_extents, "unknown_omission_extent")
                rows, keys = evidence["classifications"], ("extent_id",)
            else:
                require(
                    omission["record_type"] == "target_criterion"
                    and omission["proof_id"] in targets[omission["target_id"]]["proof_ids"],
                    "unknown_omission_type_or_target",
                )
                rows, keys = evidence["target_criteria"], ("target_id", "proof_id", "purpose")
            require(
                not any(all(row[key] == omission[key] for key in keys) for row in rows),
                "omission_has_authorized_record",
            )

    def match_proofs(
        self, inference: HybridInferenceResult, identified: tuple[ProofDescriptor, ...]
    ) -> None:
        descriptors = self.authored["proof_descriptors"]
        candidates = {
            row["id"]: [proof for proof in identified if self.matches_proof(inference, row, proof)]
            for row in descriptors
        }
        for alias, matches in candidates.items():
            if not matches:
                self.diagnostics.append({"code": "authored_proof_unmatched", "proof_id": alias})
            elif (
                len(matches) != 1 or sum(matches[0] in group for group in candidates.values()) != 1
            ):
                self.diagnostics.append({"code": "authored_proof_ambiguous", "proof_id": alias})
            else:
                self.proofs[alias] = matches[0]
        for proof in identified:
            if proof not in self.proofs.values():
                self.diagnostics.append(
                    {
                        "code": "issued_proof_unmatched",
                        "view": proof.view,
                        "output": proof.output.model_dump(mode="json"),
                    }
                )

    def matches_proof(
        self, inference: HybridInferenceResult, row: dict, proof: ProofDescriptor
    ) -> bool:
        rule = risk.ProofRuleReference.model_validate(row["rule"])
        if proof.proof != rule or tuple(proof.participants) != tuple(
            self.extents.get(alias) for alias in row["premises"]
        ):
            return False
        nodes = inference.rules.proof.nodes
        root = nodes[proof.output.proof_root]
        leaves = [nodes[node] for node in root.children]
        if (root.rule_id, root.rule_version) != (rule.rule_id, rule.rule_version):
            return False

        def coordinates(binding: risk.ExtentBinding) -> tuple:
            return binding.occurrence, binding.extent.statement_id, binding.extent.spans

        def leaf_coordinates(node) -> tuple:
            claim = node.claim
            event = next(
                (event for event in self.events.values() if event.source == claim.source), None
            )
            return (
                event.occurrence if event else None,
                claim.statement.statement_id,
                claim.statement.source_spans,
            )

        claims = [node for node in leaves if node.claim is not None]
        if tuple(leaf_coordinates(node) for node in claims if node.claim.eligible) != tuple(
            map(coordinates, proof.participants)
        ) or {leaf_coordinates(node) for node in claims if not node.claim.eligible} != {
            coordinates(self.extents[alias]) for alias in row["counterevidence_extent_ids"]
        }:
            return False
        expected_endpoints = {
            self.entity_ref(self.events[item["event_id"]], item["entity_id"]): item["extent_id"]
            for item in row["join"]["endpoints"]
        }
        if len(expected_endpoints) != len(row["join"]["endpoints"]) or any(
            self.extents[extent].occurrence.operation_id != ref.operation_id
            or extent not in row["premises"]
            for ref, extent in expected_endpoints.items()
        ):
            return False
        links = [node.identity_link for node in leaves if node.identity_role == "premise"]
        join_value = row["join"]["value"]
        authorized = {
            item.entity: item.assertion_id
            for item in self.assertions.values()
            if item.value == join_value and item.entity in expected_endpoints
        }
        if len(links) != 1 or (
            links[0].status is not IdentityLinkStatus.MATCH
            or {links[0].left, links[0].right} != expected_endpoints.keys()
            or authorized.keys() != expected_endpoints.keys()
            or not any(
                {assertion.assertion_id for assertion in support.assertions}
                == set(authorized.values())
                for support in links[0].support
            )
        ):
            return False
        head = row["conclusion"]
        if root.predicate != head["predicate"] or len(root.arguments) != 3:
            return False
        actor, joined, value = root.arguments
        return (
            actor.entity is not None
            and actor.entity.entity_id == self.uid("entity", head["actor_entity_id"])
            and joined.entity in expected_endpoints
            and join_value == head["joined_item_value"]
            and value.literal == LiteralValue.model_validate_json(json.dumps(head["value"]))
        )

    def target(self, row: dict, proof_id: str) -> risk.RecommendationTarget:
        if row["kind"] == "linked_extent":
            return risk.RecommendationTarget(linked_extent=self.extents[row["extent_id"]])
        return risk.RecommendationTarget(combined=self.proofs[proof_id].output)

    def issue_proof_evidence(self, context: risk.ImpactContext) -> None:
        evidence = self.authored["authorized_evidence"]
        impact = self.defaults["impact_context"]
        targets = {row["id"]: row for row in self.authored["targets"]}
        for row in evidence["impact"]:
            proof_id = row.get("combined")
            if proof_id is not None and proof_id not in self.proofs:
                self.diagnostics.append(
                    {"code": "impact_subject_unmatched", "evidence_id": row["id"]}
                )
                continue
            self.issue(
                row["id"],
                risk.AuthorityRole.ATTEST_IMPACT,
                risk.ImpactEvidence(
                    context=context,
                    individual=self.extents[row["individual"]] if proof_id is None else None,
                    combined=self.proofs[proof_id].output if proof_id is not None else None,
                    facts=tuple(
                        risk.ImpactFact(
                            axis=axis,
                            kind=risk.ImpactFactKind(impact["fact_kind"]),
                            fact_id=impact["fact_id"],
                            qualitative_value=row[axis.value],
                            basis=row["source_record"],
                        )
                        for axis in context.standard.axes
                    ),
                    validity=self.policy.validity,
                ),
            )
        for row in evidence["target_criteria"]:
            proof_id = row["proof_id"]
            if proof_id not in self.proofs:
                self.diagnostics.append(
                    {"code": "criterion_subject_unmatched", "evidence_id": row["id"]}
                )
                continue
            self.issue(
                row["id"],
                risk.AuthorityRole.CLASSIFY,
                risk.TargetCriterionEvidence(
                    scope=self.policy.scope,
                    policy=self.policy_ref,
                    target=self.target(targets[row["target_id"]], proof_id),
                    proof=self.proofs[proof_id].output,
                    purpose=risk.TargetCriterionPurpose(row["purpose"]),
                    basis=classification_basis(row["basis"]),
                    validity=self.policy.validity,
                    classification_policy=(
                        self.policy.classification_policies[0]
                        if row.get("classification_policy_ref") is not None
                        else None
                    ),
                ),
            )


async def reconstruct(
    data: dict, case: dict, policy: risk.InstitutionPolicySnapshot
) -> tuple[CaseEvidence, HybridInferenceResult, RiskEngine]:
    authored, defaults = data["policy"], data["defaults"]
    boundary = risk.RecipientBoundary(
        scope=ScopeKey.model_validate(authored["scope"]),
        route=risk.VersionReference.model_validate(authored["route"]),
    )
    business = risk.BusinessFunction.model_validate(authored["business"])
    now = datetime.fromisoformat(defaults["evaluated_at"])
    require(
        defaults["validity_ref"] == "policy.validity" and policy.validity.contains(now),
        "invalid_evaluation_window",
    )
    store = InMemoryEvidenceStore(
        initial_history_known_empty=defaults["initial_history_known_empty"]
    )
    impact = defaults["impact_context"]
    standard = risk.ImpactStandard.model_validate_json(json.dumps(impact["standard"]))
    grants = {
        role: risk.AuthorityGrant(
            grant_id=stable_id(case["case_id"], "grant", role),
            issuer_id={
                risk.AuthorityRole.ISSUE_POLICY: authored["policy_issuer_id"],
                risk.AuthorityRole.APPROVE_POLICY: authored["independent_approver_id"],
            }.get(role, f"pilot-synthetic-{role}"),
            role=role,
            scope=policy.scope,
            validity=policy.validity,
        )
        for role in risk.AuthorityRole
    }
    ledger, issued_credentials = InMemorySyntheticLedger.bootstrap(
        store,
        grants.values(),
        clock=lambda: now,
        impact_standards=(standard,),
    )
    credentials = {role: issued_credentials[grant.grant_id] for role, grant in grants.items()}
    publication = ledger.issue(credentials[risk.AuthorityRole.ISSUE_POLICY], policy)
    policy_ref = publication.issuance.reference
    evidence = CaseEvidence(
        case,
        defaults,
        boundary,
        business,
        policy,
        now,
        store,
        ledger,
        credentials,
        policy_ref,
    )
    evidence.register("policy.publication", publication)
    evidence.register(
        "policy.approval",
        ledger.approve_policy(
            credentials[risk.AuthorityRole.APPROVE_POLICY],
            policy_ref,
        ),
    )
    evidence.issue(
        "policy.route",
        risk.AuthorityRole.MAP_ROUTE,
        RouteMapping(business=business, boundary=boundary, validity=policy.validity),
    )
    evidence.validate_authorizations()
    events = case["events"]
    require(
        bool(events) and events[-1]["event_id"] == case["assessment_event_id"],
        "assessment_event_is_not_final",
    )
    for turn, event in enumerate(events, 1):
        last = turn == len(events)
        require(
            event["event_id"] not in evidence.events
            and event["turn"] == turn
            and event["role"] == ("P" if last else "H")
            and event["state"] == ("PENDING" if last else "SENT_CONFIRMED")
            and (event["delivery"] is None) == last
            and datetime.fromisoformat(event["observed_at"]) <= now,
            "invalid_event_sequence",
        )
        evidence.stage(event)
    authority = evidence.issue_base_evidence()
    validity = tuple(evidence.validity)
    hybrid = HybridInferenceEngine(
        KnowledgeGraphRetriever(store, limits=GRAPH_LIMITS),
        NoModel(),
        rule_limits=RULE_LIMITS,
        limits=SEMANTIC_LIMITS,
    )
    engine = RiskEngine(hybrid, ledger, context_provider=lambda _: (authority, validity))
    inference = await hybrid.evaluate(
        boundary.scope,
        authority=authority,
        current=evidence.current,
        validity=validity,
    )
    require(inference.metrics.calls == 0, "model_call_forbidden")
    evidence.match_proofs(
        inference,
        engine.identify_proofs(
            inference,
            business=business,
            current=evidence.current,
        ),
    )
    evidence.issue_proof_evidence(
        risk.ImpactContext(
            business=business,
            boundary=boundary,
            subject_id=impact["subject_id"],
            assessed_at=now,
            standard=standard,
        )
    )
    return evidence, inference, engine
