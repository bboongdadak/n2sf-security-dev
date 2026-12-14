"""Classify one text using the shared local Ollama analyzer and a development policy."""

import argparse
import asyncio
import sys
from pathlib import Path
from uuid import uuid4

from pydantic import ValidationError

from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import LLMError, OllamaClient
from security_engine.core.models import AnalysisStatus, InputContext, InputData, InputDirection
from security_engine.engines.classification import (
    ClassificationPolicy,
    ClassificationReason,
    ClassificationResult,
    ClassificationStatus,
    SecurityGrade,
    classify,
)

_DEFAULT_POLICY = Path(__file__).resolve().parents[1] / "policies/classification/prototype.json"
_GRADE_LABELS = {
    SecurityGrade.C: "C (기밀)",
    SecurityGrade.S: "S (민감)",
    SecurityGrade.O: "O (공개)",
    None: "미분류",
}
_STATUS_LABELS = {
    AnalysisStatus.SUCCESS: "분석 완료",
    AnalysisStatus.PARTIAL: "일부 분석 완료",
    AnalysisStatus.FAILED: "분석 실패",
}
_REASON_LABELS = {
    ClassificationReason.PROTECTIVE_RULE_MATCH: "보호 규칙에 해당합니다",
    ClassificationReason.EXPLICIT_PUBLIC_APPROVAL: "공개 승인 문구와 일치합니다",
    ClassificationReason.ANALYSIS_INCOMPLETE: "분석이 불완전합니다",
    ClassificationReason.POLICY_SCOPE_MISMATCH: "입력의 기관이 정책 적용 범위와 다릅니다",
    ClassificationReason.NO_MATCH: "적용할 분류 규칙을 찾지 못했습니다",
    ClassificationReason.GENERAL_QUERY_CONFIRMED: "보호정보가 없는 일반 질의 전체 문구를 확인했습니다",
}


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse errors can include unquoted input text.
        super().error("인수를 확인하세요. 사용법은 --help에서 확인할 수 있습니다.")


async def _classify_text(text: str, policy: ClassificationPolicy) -> ClassificationResult:
    source = InputData(
        input_id=uuid4(),
        context=InputContext(
            request_id=uuid4(),
            direction=InputDirection.INPUT,
            organization_id=policy.organization_id,
        ),
        text=text,
    )
    async with OllamaClient() as client:
        analysis = await InformationAnalyzer(client).analyze(source)
    return classify(analysis, policy)


def _format_text(result: ClassificationResult) -> str:
    reasons = ", ".join(_REASON_LABELS[reason] for reason in result.reason_codes)
    rule_ids = ", ".join(dict.fromkeys(item.rule_id for item in result.evidence))
    if result.general_evidence is not None:
        rule_ids = result.general_evidence.rule_id
    grade_label = (
        "등급 부여 대상 아님" if result.classification_status is ClassificationStatus.GENERAL
        else _GRADE_LABELS[result.recommended_grade]
    )
    review = "필요" if result.review_required else "불필요"
    return "\n".join(
        (
            f"분류 등급:  {grade_label}",
            f"분류 상태:  {result.classification_status.value}",
            f"분류 근거: {reasons}",
            f"적용 규칙: {rule_ids or '없음'}",
            f"분석 상태:  {_STATUS_LABELS[result.analysis_status]}",
            f"재검토:  {review}",
        )
    )


def main(argv: list[str] | None = None) -> int:
    parser = _ArgumentParser(description="텍스트의 보안등급을 분류합니다.", allow_abbrev=False)
    parser.add_argument("--text", help="분류할 텍스트. 생략하면 한 줄을 입력받습니다.")
    parser.add_argument("--policy", type=Path, default=_DEFAULT_POLICY, help="분류 정책 JSON 경로")
    parser.add_argument(
        "--format", choices=("json", "text"), default="json", help="출력 형식 (기본값: json)"
    )
    args = parser.parse_args(argv)

    try:
        policy = ClassificationPolicy.model_validate_json(args.policy.read_bytes())
    except (OSError, ValueError):
        print("분류 정책 JSON을 읽거나 검증할 수 없습니다.", file=sys.stderr)
        return 2

    try:
        text = args.text
        if text is None:
            print("분류할 문장을 입력하세요.", file=sys.stderr, flush=True)
            text = input()
        if not text.strip():
            print("분류할 문장을 입력해야 합니다.", file=sys.stderr)
            return 2
        result = asyncio.run(_classify_text(text, policy))
    except (EOFError, UnicodeError):
        print("입력 문장을 읽을 수 없습니다.", file=sys.stderr)
        return 2
    except ValidationError:
        print("분류의 입력 또는 결과 형식을 검증할 수 없습니다.", file=sys.stderr)
        return 2
    except LLMError:
        print("내부 분석 모델을 준비하거나 종료할 수 없습니다.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("분류를 취소했습니다.", file=sys.stderr)
        return 130

    if args.format == "text":
        print(_format_text(result), end="\n\n")
    else:
        print(result.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
