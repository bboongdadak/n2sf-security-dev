"""Evaluate the team's pure classifier and DIFC function on versioned synthetic inputs."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from policy.decisions import decide
from schemas.decisions import (
    Action,
    AggregationResult,
    BoundAnalysis,
    Classification,
    CombinationRisk,
    DecisionRequest,
    Grade,
    RequestContext,
)
from security_engine.api.admin_evaluation_inference import evaluate_schedule
from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    Entity,
    EntityReference,
    InputContext,
    InputData,
    InputDirection,
    LiteralDatatype,
    LiteralValue,
    SourceSpan,
    Statement,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
)
from security_engine.engines.classification import (
    ClassificationPolicy,
    PublicApproval,
    RawDetector,
    RawPatternRule,
    SecurityGrade,
    StatementRule,
    classify,
)
from security_engine.storage.admin import AdminStore
from security_engine.storage.admin_evaluation import EvaluationRun, latest_runs

SUITE_VERSION = "synthetic-classification-inference-difc-v2"
SYNTHETIC_ORG = "evaluation-sandbox"
NOTICE = "가상 별빛 전시회는 무료입니다."
BUDGET = "가상 전시장 조명 예산은 70원입니다."
TOKEN_TEXT = "합성 전시 좌석 표식은 보라종입니다."
SYNTHETIC_POLICY = ClassificationPolicy(
    policy_id="evaluation-classification",
    version="1",
    organization_id=SYNTHETIC_ORG,
    statement_rules=(StatementRule(rule_id="budget", grade=SecurityGrade.S, predicate="budget"),),
    raw_rules=(
        RawPatternRule(
            rule_id="key-marker", grade=SecurityGrade.C, detector=RawDetector.PRIVATE_KEY_HEADER
        ),
    ),
    public_approvals=(PublicApproval(rule_id="exhibition-notice", text=NOTICE),),
)


def _classification(text: str, *, has_budget_fact: bool = False) -> tuple[str, str]:
    source = InputData(
        input_id=uuid4(),
        context=InputContext(
            request_id=uuid4(), direction=InputDirection.INPUT, organization_id=SYNTHETIC_ORG
        ),
        text=text,
    )
    entities = ()
    statements = ()
    if has_budget_fact:
        entity = Entity(entity_id=uuid4(), entity_type="project")
        entities = (entity,)
        statements = (
            Statement(
                statement_id=uuid4(),
                subject=EntityReference(entity_id=entity.entity_id),
                predicate="budget",
                object=LiteralValue(datatype=LiteralDatatype.INTEGER, value=70),
                polarity=StatementPolarity.POSITIVE,
                certainty=StatementCertainty.CERTAIN,
                is_hypothetical=False,
                origin=StatementOrigin.EXTRACTED,
                source_spans=(SourceSpan(input_id=source.input_id, start=0, end=len(text)),),
            ),
        )
    analysis = AnalysisResult(
        input=source,
        metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic-input"),
        status=AnalysisStatus.SUCCESS,
        entities=entities,
        statements=statements,
    )
    result = classify(analysis, SYNTHETIC_POLICY)
    return result.recommended_grade or "UNCLASSIFIED", result.reason_codes[0]


@dataclass(frozen=True)
class FlowCase:
    case_id: str
    label: str
    expected: Action
    original: Grade
    effective: Grade
    permission_verified: bool = True
    after_mask: Grade | None = None


FLOW_CASES = (
    FlowCase("public", "공개 등급 · 전송 권한 확인", "ALLOW", "O", "O"),
    FlowCase("restricted", "민감 등급 원문", "BLOCK", "S", "S"),
    FlowCase("combined", "공개 정보 결합으로 기밀 등급 도달", "BLOCK", "O", "C"),
    FlowCase("no-permission", "전송 권한 미확인", "HOLD", "O", "O", permission_verified=False),
    FlowCase("replaced", "마스킹 후 공개 등급 확인", "MASK", "O", "S", after_mask="O"),
    FlowCase("still-sensitive", "마스킹 후에도 결합 위험 유지", "HOLD", "O", "S", after_mask="S"),
)


def _flow_decision(case: FlowCase) -> tuple[str, str]:
    request = DecisionRequest(
        request_id=str(uuid4()), destination="http://127.0.0.1:18000/chat", prompt=TOKEN_TEXT
    )
    context = RequestContext(
        request_id=request.request_id,
        principal_id="synthetic-reviewer",
        session_id="synthetic-session",
        permissions=frozenset({"external_llm.send"}) if case.permission_verified else None,
    )

    def synthetic_analysis(version: int, prompt: str) -> BoundAnalysis | None:
        effective = case.effective if version == 1 else case.after_mask
        if effective is None or version not in (1, 2):
            return None
        original = case.original if version == 1 else "O"
        return BoundAnalysis(
            body_version=version,
            prompt=prompt,
            result=AggregationResult(
                schema_version="0.1",
                request_id=request.request_id,
                analysis_id=f"synthetic-body-{version}",
                principal_id=context.principal_id,
                session_id=context.session_id,
                destination_id="external-llm",
                direction="input",
                analysis_status="success",
                classification=Classification(original_grade=original, effective_grade=effective),
                combination_risk=CombinationRisk(detected=(effective != original)),
            ),
            mask_targets=("보라종",) if version == 1 else (),
        )

    result = decide(request, context, synthetic_analysis).response
    if result.action == "MASK" and (not result.masked_prompt or "보라종" in result.masked_prompt):
        return "INVALID_MASK", "mask_target_present"
    return result.action, result.reason_code


def _case_result(
    case_id: str, stage: str, label: str, expected: str, evaluate: Callable[[], tuple[str, str]]
) -> dict:
    try:
        actual, reason_code = evaluate()
    except Exception:
        # Count a broken case as a failure while preserving results for the remaining cases.
        actual, reason_code = "ERROR", "evaluation_error"
    return {
        "case_id": case_id,
        "stage": stage,
        "label": label,
        "expected": expected,
        "actual": actual,
        "passed": actual == expected,
        "reason_code": reason_code,
    }


def run_evaluation(store: AdminStore, organization_id: str) -> dict:
    classifications = (
        ("approved", "공개 승인 문장 일치", NOTICE, False, "O"),
        ("budget", "합성 예산 명제", BUDGET, True, "S"),
        ("key-marker", "비밀키 시작 표식", "형식 예시: -----BEGIN PRIVATE KEY-----", False, "C"),
        ("unclassified", "분류 규칙 미일치", "오늘 하늘은 맑습니다.", False, "UNCLASSIFIED"),
    )
    cases = [
        _case_result(
            case_id,
            "classification",
            label,
            expected,
            lambda text=text, budget=budget: _classification(text, has_budget_fact=budget),
        )
        for case_id, label, text, budget, expected in classifications
    ]
    cases.extend(
        [
            _case_result(
                "linked-schedule",
                "aggregation",
                "같은 설비의 운영 주체와 점검일 결합",
                "COMBINED",
                lambda: evaluate_schedule(same_asset=True),
            ),
            _case_result(
                "distinct-schedule",
                "aggregation",
                "서로 다른 설비의 운영 주체와 점검일",
                "NO_COMBINATION",
                lambda: evaluate_schedule(same_asset=False),
            ),
        ]
    )
    cases.extend(
        _case_result(
            case.case_id, "difc", case.label, case.expected, lambda case=case: _flow_decision(case)
        )
        for case in FLOW_CASES
    )
    passed = sum(case["passed"] for case in cases)
    record = EvaluationRun(
        run_id=str(uuid4()),
        organization_id=organization_id,
        suite_version=SUITE_VERSION,
        created_at=datetime.now(UTC),
        results={
            "total": len(cases),
            "passed": passed,
            "accuracy": passed / len(cases),
            "cases": cases,
        },
    )
    with store.sessions.begin() as session:
        session.add(record)
    return record.summary()


def list_evaluations(store: AdminStore, organization_id: str) -> dict:
    with store.sessions() as session:
        return {"items": latest_runs(session, organization_id)}
