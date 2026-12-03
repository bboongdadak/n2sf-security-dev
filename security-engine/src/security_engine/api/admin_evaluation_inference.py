"""Known-answer cross-input schedule cases for the administrative evaluation."""

from datetime import UTC, datetime
from uuid import uuid4

from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    CoverageStatus,
    CrossInputEntityReference,
    Entity,
    EntityEvidenceKind,
    EntityReference,
    ExposureEvent,
    ExposureState,
    IdentifierNamespace,
    IdentityAuthoritySnapshot,
    InputContext,
    InputData,
    InputDirection,
    LiteralDatatype,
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
from security_engine.engines.aggregation.rule_inference import (
    InferenceNovelty,
    KnowledgeGraphRetriever,
    RuleInferenceEngine,
)
from security_engine.storage import InMemoryEvidenceStore

SCOPE = ScopeKey(
    organization_id="evaluation-sandbox",
    principal_id="synthetic-reviewer",
    session_id="synthetic-session",
    recipient_scope_id="synthetic-recipient",
)
NAMESPACE = IdentifierNamespace(issuer="synthetic-exhibition-registry", namespace="exhibit")


def _input(
    text: str,
    entities: tuple[Entity, ...],
    subject: Entity,
    predicate: str,
    target: EntityReference | LiteralValue,
) -> PendingExposure:
    source = InputData(
        input_id=uuid4(),
        context=InputContext(
            request_id=uuid4(),
            direction=InputDirection.INPUT,
            organization_id=SCOPE.organization_id,
            principal_id=SCOPE.principal_id,
            session_id=SCOPE.session_id,
            destination_id="synthetic-exhibition",
        ),
        text=text,
    )
    analysis = AnalysisResult(
        input=source,
        metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic-input"),
        status=AnalysisStatus.SUCCESS,
        entities=entities,
        statements=(
            Statement(
                statement_id=uuid4(),
                subject=EntityReference(entity_id=subject.entity_id),
                predicate=predicate,
                object=target,
                origin=StatementOrigin.EXTRACTED,
                polarity=StatementPolarity.POSITIVE,
                certainty=StatementCertainty.CERTAIN,
                is_hypothetical=False,
                source_spans=(SourceSpan(input_id=source.input_id, start=0, end=len(text)),),
            ),
        ),
    )
    return PendingExposure(
        scope=SCOPE,
        operation_id=uuid4(),
        event_id=uuid4(),
        observed_at=datetime.now(UTC),
        input=source,
        analysis=analysis,
    )


def _asset_id(record: PendingExposure, entity: Entity, kind: EntityEvidenceKind, identifier: str):
    return VerifiedIdentifier(
        assertion_id=uuid4(),
        entity=CrossInputEntityReference(
            scope=SCOPE,
            operation_id=record.operation_id,
            input_id=record.input.input_id,
            analysis_id=record.analysis.metadata.analysis_id,
            entity_id=entity.entity_id,
            kind=kind,
        ),
        issuer=NAMESPACE.issuer,
        namespace=NAMESPACE.namespace,
        value=identifier,
    )


def evaluate_schedule(*, same_asset: bool) -> tuple[str, str]:
    """Change only the verified asset identity; both scenarios use the same rule registry."""
    team = Entity(entity_id=uuid4(), entity_type="department")
    prior_asset = Entity(entity_id=uuid4(), entity_type="device")
    current_asset = Entity(entity_id=uuid4(), entity_type="device")
    history = _input(
        "가상 전시부는 모형 조명을 운영한다.",
        (team, prior_asset),
        team,
        "operates",
        EntityReference(entity_id=prior_asset.entity_id),
    )
    current = _input(
        "모형 조명의 점검일은 2031-02-06이다.",
        (current_asset,),
        current_asset,
        "scheduled_for",
        LiteralValue(datatype=LiteralDatatype.STRING, value="2031-02-06"),
    )
    authority = IdentityAuthoritySnapshot(
        scope=SCOPE,
        revision=uuid4(),
        namespaces=(NAMESPACE,),
        assertions=(
            _asset_id(history, prior_asset, EntityEvidenceKind.CONFIRMED, "device-A"),
            _asset_id(
                current,
                current_asset,
                EntityEvidenceKind.PENDING,
                "device-A" if same_asset else "device-B",
            ),
        ),
    )
    evidence = InMemoryEvidenceStore(initial_history_known_empty=True)
    evidence.stage(history)
    reservation = evidence.reserve(SCOPE, history.operation_id, evidence.snapshot(SCOPE).token)
    evidence.record(
        ExposureEvent(
            scope=SCOPE,
            operation_id=history.operation_id,
            event_id=uuid4(),
            observed_at=datetime.now(UTC),
            state=ExposureState.SENT_CONFIRMED,
            actual_scope=SCOPE,
            actual_input=history.input,
            actual_analysis=history.analysis,
        ),
        reservation,
    )
    evidence.stage(current)
    engine = RuleInferenceEngine(KnowledgeGraphRetriever(evidence))
    result = engine.evaluate(SCOPE, current=current, authority=authority)
    if result.coverage != CoverageStatus.COMPLETE:
        return "UNDETERMINED", "inference_incomplete"
    if any(
        item.predicate == "operating_schedule" and item.novelty == InferenceNovelty.NEW_COMBINATION
        for item in result.confirmed
    ):
        return "COMBINED", "operating_schedule"
    if result.confirmed or result.potential:
        return "UNDETERMINED", "other_or_unconfirmed_inference"
    return "NO_COMBINATION", "no_registered_conclusion"
