"""Compare the prototype policy against synthetic inputs using the local analyzer."""

import asyncio
import sys
from pathlib import Path
from typing import NamedTuple
from uuid import uuid4

from pydantic import ValidationError

from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import LLMError, OllamaClient
from security_engine.core.models import (
    AnalysisIssueCode,
    AnalysisStatus,
    InputContext,
    InputData,
    InputDirection,
)
from security_engine.engines.classification import ClassificationPolicy, SecurityGrade, classify

_POLICY_PATH = Path(__file__).resolve().parents[1] / "policies/classification/prototype.json"
_GRADE_LABELS = {
    SecurityGrade.C: "C (기밀)",
    SecurityGrade.S: "S (민감)",
    SecurityGrade.O: "O (공개)",
    None: "미분류",
}
_STATUS_LABELS = {
    AnalysisStatus.SUCCESS: "완료",
    AnalysisStatus.PARTIAL: "일부 완료",
    AnalysisStatus.FAILED: "실패",
}


class Case(NamedTuple):
    label: str
    text: str
    grade: SecurityGrade | None


async def _check(policy: ClassificationPolicy) -> int:
    notice = policy.public_approvals[0].text
    cases = (
        Case("사업 예산", "모의물결사업의 예산은 2만 원이다.", SecurityGrade.S),
        Case("정보시스템 IP", "가상정보시스템의 IP 주소는 192.0.2.44이다.", SecurityGrade.S),
        Case("부정 예산", "모의물결사업의 예산은 2만 원이 아니다.", None),
        Case("가정 예산", "모의물결사업의 예산이 2만 원이라고 가정합니다.", None),
        Case("불확실한 예산", "모의물결사업의 예산은 2만 원일 수도 있습니다.", None),
        Case("승인 공지", notice, SecurityGrade.O),
        Case("승인 공지에 내용 추가", notice + " 추가 확인이 필요합니다.", None),
        Case(
            "승인 공지에 가상 개인키 헤더 추가",
            notice + "\n-----BEGIN PRIVATE KEY-----",
            SecurityGrade.C,
        ),
    )
    passed = 0
    print(f"실제 모델 분류 검증 · {len(cases)}건", flush=True)
    async with OllamaClient() as client:
        analyzer = InformationAnalyzer(client)
        for case in cases:
            source = InputData(
                input_id=uuid4(),
                context=InputContext(
                    request_id=uuid4(),
                    organization_id=policy.organization_id,
                    direction=InputDirection.INPUT,
                ),
                text=case.text,
            )
            analysis = await analyzer.analyze(source)
            result = classify(analysis, policy)
            status = result.analysis_status
            expected_review = status is not AnalysisStatus.SUCCESS or case.grade is None
            matched = (
                status is not AnalysisStatus.FAILED
                and AnalysisIssueCode.PROCESSING_ERROR not in analysis.issues
                and result.recommended_grade == case.grade
                and result.review_required == expected_review
            )
            passed += int(matched)
            review = "필요" if result.review_required else "불필요"
            verdict = "통과" if matched else "실패"
            grade = _GRADE_LABELS[result.recommended_grade]
            lines = [
                "",
                f"[{verdict}] {case.label} · {grade}",
                f"  분석 {_STATUS_LABELS[status]} / 재검토 {review}",
            ]
            if result.recommended_grade != case.grade:
                lines.append(f"  기대 등급 · {_GRADE_LABELS[case.grade]}")
            if result.evidence:
                rules = ", ".join(dict.fromkeys(item.rule_id for item in result.evidence))
                lines.append(f"  적용 규칙 · {rules}")
            if not matched and analysis.issues:
                lines.append(f"  분석 이슈 · {', '.join(analysis.issues)}")
            print("\n".join(lines), flush=True)
    print(f"\n총 {len(cases)}건 · 통과 {passed}건 · 실패 {len(cases) - passed}건")
    return int(passed != len(cases))


def main() -> int:
    try:
        policy = ClassificationPolicy.model_validate_json(_POLICY_PATH.read_bytes())
    except (OSError, ValidationError):
        print("시연 분류 정책을 읽거나 검증할 수 없습니다.", file=sys.stderr)
        return 2
    if not policy.public_approvals:
        print("시연 분류 정책에 공개 승인 문구가 필요합니다.", file=sys.stderr)
        return 2

    try:
        return asyncio.run(_check(policy))
    except LLMError:
        print("로컬 분석 모델을 준비하거나 종료할 수 없습니다.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("분류 검증을 취소했습니다.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
