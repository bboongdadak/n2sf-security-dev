"""Compare the prototype policy against synthetic inputs using the local analyzer."""

import argparse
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
    rule_id: str | None = None


_PAYROLL_CASES = (
    Case(
        "등록 직원 급여",
        "직원 가상모래의 월급은 3,200,000원이다.",
        SecurityGrade.S,
        "registered-employee-salary",
    ),
    Case(
        "등록 직원 이번 달 월급",
        "직원 가상모래의 이번 달 월급은 320만 원입니다.",
        SecurityGrade.S,
        "registered-employee-salary",
    ),
    Case(
        "등록 직원 기본급",
        "직원 가상모래의 기본급은 3,200,000원 입니다.",
        SecurityGrade.S,
        "registered-employee-salary",
    ),
    Case("미등록 직원 급여", "직원 가상바다의 월급은 3,200,000원이다.", None),
    Case("등록 직원 월급 부정", "직원 가상모래의 이번 달 월급은 320만 원이 아니다.", None),
    Case("등록 직원 기본급 가정", "직원 가상모래의 기본급은 320만 원이라고 가정한다.", None),
    Case("일반 급여 문의", "우리 조직의 평균 월급은 얼마인가요?", None),
)


def _all_cases(notice: str) -> tuple[Case, ...]:
    return (
        Case("사업 예산", "모의물결사업의 예산은 2만 원이다.", SecurityGrade.S),
        Case("등록 IP 서술", "청포도시스템의 IP 주소는 192.0.2.44이다.", SecurityGrade.S),
        Case(
            "미등록 IP의 시스템 관계", "가상정보시스템의 IP 주소는 192.0.2.46이다.", SecurityGrade.S
        ),
        Case("등록 IP 질문", "청포도 IP가 192.0.2.44 맞아?", SecurityGrade.S),
        Case("등록 IP 요청", "청포도 IP가 192.0.2.44인데 접속해서 확인해봐.", SecurityGrade.S),
        Case("미등록 IP 요청", "192.0.2.46으로 확인해봐.", None),
        Case("미등록 IP 가정", "청포도 IP가 192.0.2.45라고 가정해봐.", None),
        Case("부정 예산", "모의물결사업의 예산은 2만 원이 아니다.", None),
        Case("가정 예산", "모의물결사업의 예산이 2만 원이라고 가정합니다.", None),
        Case("불확실한 예산", "모의물결사업의 예산은 2만 원일 수도 있습니다.", None),
        Case(
            "등록 개인 평가", "가상모래는 직원이다. 가상모래의 평가 결과는 A이다.", SecurityGrade.S
        ),
        Case("미등록 개인 평가", "가상바다는 직원이다. 가상바다의 평가 결과는 A이다.", None),
        *_PAYROLL_CASES,
        Case(
            "등록 시스템 점검 일정",
            "유리강 시스템의 정기 점검 일정은 2043년 11월 21일이다.",
            SecurityGrade.S,
        ),
        Case(
            "Bearer 인증 헤더",
            "Authorization: Bearer synthetic-demo-token-0123456789",
            SecurityGrade.C,
        ),
        Case("승인 공지", notice, SecurityGrade.O),
        Case("승인 공지에 내용 추가", notice + " 추가 확인이 필요합니다.", None),
        Case(
            "승인 공지에 가상 개인키 헤더 추가",
            notice + "\n-----BEGIN PRIVATE KEY-----",
            SecurityGrade.C,
        ),
    )


async def _check(policy: ClassificationPolicy, cases: tuple[Case, ...]) -> int:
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
            rules = tuple(dict.fromkeys(item.rule_id for item in result.evidence))
            expected_rule_found = case.rule_id is None or case.rule_id in rules
            matched = (
                expected_rule_found
                and status is not AnalysisStatus.FAILED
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
            if rules:
                lines.append(f"  적용 규칙 · {', '.join(rules)}")
            if not expected_rule_found:
                lines.append(f"  기대 규칙 · {case.rule_id}")
            if not matched and analysis.issues:
                lines.append(f"  분석 이슈 · {', '.join(analysis.issues)}")
            print("\n".join(lines), flush=True)
    print(f"\n총 {len(cases)}건 · 통과 {passed}건 · 실패 {len(cases) - passed}건")
    return int(passed != len(cases))


def main() -> int:
    parser = argparse.ArgumentParser(description="Ollama로 합성 분류 사례를 확인합니다.")
    parser.add_argument("--payroll", action="store_true", help="급여 사례만 확인합니다.")
    args = parser.parse_args()

    try:
        policy = ClassificationPolicy.model_validate_json(_POLICY_PATH.read_bytes())
    except (OSError, ValidationError):
        print("시연 분류 정책을 읽거나 검증할 수 없습니다.", file=sys.stderr)
        return 2
    if not args.payroll and not policy.public_approvals:
        print("시연 분류 정책에 공개 승인 문구가 필요합니다.", file=sys.stderr)
        return 2

    cases = _PAYROLL_CASES if args.payroll else _all_cases(policy.public_approvals[0].text)
    try:
        return asyncio.run(_check(policy, cases))
    except LLMError:
        print("로컬 분석 모델을 준비하거나 종료할 수 없습니다.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("분류 검증을 취소했습니다.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
