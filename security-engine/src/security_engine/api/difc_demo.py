"""Explicit synthetic inputs for exercising the team's real DIFC policy on loopback."""

from datetime import UTC, datetime
from uuid import uuid5

from schemas.decisions import (
    AggregationResult,
    BoundAnalysis,
    Classification,
    CombinationRisk,
    DecisionRequest,
    RequestContext,
)
from security_engine.api.admin_models import AnalysisIngest
from security_engine.api.difc_audit import admin_request_id
from security_engine.api.extension_demo import MASKED_TEXT, PUBLIC_TEXT
from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    InputContext,
    InputData,
    InputDirection,
    ScopeKey,
)

DEMO_DESTINATION = "http://127.0.0.1:18000/chat"
DEMO_CONVERSATION = "difc-audit-demo"
DEMO_CODE = "공유 코드 DEMO-1234"
DEMO_TRIPLE = "공유 코드 ALPHA-1111 BETA-2222 GAMMA-3333"
DEMO_TRIPLE_MASKED = "공유 코드 [마스킹됨] [마스킹됨] [마스킹됨]"
DEMO_PRIVATE = "훈련용 -----BEGIN PRIVATE KEY-----"
DEMO_SCOPE = ScopeKey(
    organization_id="difc-demo-org",
    principal_id="difc-demo-user",
    session_id="difc-demo-session",
    recipient_scope_id="difc-demo-receiver",
)


def resolve_demo_context(request: DecisionRequest) -> RequestContext | None:
    if request.conversation_id != DEMO_CONVERSATION or request.destination != DEMO_DESTINATION:
        return None
    return RequestContext(
        request_id=request.request_id,
        principal_id=DEMO_SCOPE.principal_id,
        session_id=DEMO_SCOPE.session_id,
        conversation_id=DEMO_CONVERSATION,
        permissions=frozenset({"external_llm.send"}),
    )


def analyze_demo_body(
    request: DecisionRequest, version: int, prompt: str
) -> tuple[BoundAnalysis, AnalysisIngest] | None:
    # Only these published examples have synthetic grade and combination evidence.
    samples = {
        (1, PUBLIC_TEXT): ("O", "O", ()),
        (1, DEMO_CODE): ("O", "S", ("DEMO-1234",)),
        (1, DEMO_PRIVATE): ("C", "C", ()),
        (2, MASKED_TEXT): ("O", "O", ()),
        (1, DEMO_TRIPLE): ("O", "S", ("ALPHA-1111",)),
        (2, "공유 코드 [마스킹됨] BETA-2222 GAMMA-3333"): ("O", "S", ("BETA-2222",)),
        (3, "공유 코드 [마스킹됨] [마스킹됨] GAMMA-3333"): ("O", "S", ("GAMMA-3333",)),
        (4, DEMO_TRIPLE_MASKED): ("O", "O", ()),
    }
    grades = samples.get((version, prompt))
    if grades is None:
        return None
    original, effective, targets = grades
    request_id = admin_request_id(request.request_id)
    input_id = uuid5(request_id, f"difc-demo-input:{version}")
    analysis_id = uuid5(request_id, f"difc-demo-analysis:{version}")
    result = AnalysisResult(
        metadata=AnalysisMetadata(analysis_id=analysis_id, analyzer="synthetic-difc-demo"),
        input=InputData(
            input_id=input_id,
            text=prompt,
            context=InputContext(
                request_id=request_id,
                organization_id=DEMO_SCOPE.organization_id,
                principal_id=DEMO_SCOPE.principal_id,
                session_id=DEMO_SCOPE.session_id,
                destination_id="external-llm",
                direction=InputDirection.INPUT,
                received_at=datetime.now(UTC),
            ),
        ),
        status=AnalysisStatus.SUCCESS,
    )
    bound = BoundAnalysis(
        body_version=version,
        prompt=prompt,
        result=AggregationResult(
            schema_version="0.1",
            request_id=request.request_id,
            analysis_id=str(analysis_id),
            principal_id=DEMO_SCOPE.principal_id,
            session_id=DEMO_SCOPE.session_id,
            direction="input",
            destination_id="external-llm",
            analysis_status="success",
            classification=Classification(original_grade=original, effective_grade=effective),
            combination_risk=CombinationRisk(detected=original != effective),
        ),
        mask_targets=targets,
    )
    return bound, AnalysisIngest(
        scope=DEMO_SCOPE, variant="original" if version == 1 else "masked", result=result
    )
