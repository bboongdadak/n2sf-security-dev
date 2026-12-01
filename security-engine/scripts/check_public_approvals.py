from pathlib import Path
from uuid import uuid4

from pydantic import ValidationError

from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    InputContext,
    InputData,
    InputDirection,
)
from security_engine.engines.classification import ClassificationPolicy, SecurityGrade, classify

_POLICY_PATH = (
    Path(__file__).resolve().parents[1] / "policies" / "classification" / "prototype.json"
)
_EXTRA_SENTENCE = " 추가 문장입니다."
_GRADE_LABELS = {
    SecurityGrade.C: "C (기밀)",
    SecurityGrade.S: "S (민감)",
    SecurityGrade.O: "O (공개)",
    None: "미분류",
}


def _classify_text(text: str, policy: ClassificationPolicy) -> tuple[SecurityGrade | None, bool]:
    analysis = AnalysisResult(
        input=InputData(
            input_id=uuid4(),
            context=InputContext(
                request_id=uuid4(),
                direction=InputDirection.INPUT,
                organization_id=policy.organization_id,
            ),
            text=text,
        ),
        metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="synthetic-public-approval-check"),
        status=AnalysisStatus.SUCCESS,
    )
    result = classify(analysis, policy)
    return result.recommended_grade, result.review_required


def _display(grade: SecurityGrade | None, review_required: bool) -> str:
    review = "필요" if review_required else "불필요"
    return f"권장 등급 {_GRADE_LABELS[grade]} | 재검토 {review}"


def main() -> int:
    print("공개 승인 일치 검사 (합성 분석 결과 사용)")
    try:
        policy = ClassificationPolicy.model_validate_json(_POLICY_PATH.read_bytes())
    except OSError:
        print("[실패] 임시 분류 정책 파일을 읽을 수 없습니다.")
        return 2
    except ValidationError:
        print("[실패] 임시 분류 정책 파일의 형식이 올바르지 않습니다.")
        return 2
    if not policy.public_approvals:
        print("[실패] 검사할 공개 승인 문장이 없습니다.")
        return 2

    approved_texts = {approval.text for approval in policy.public_approvals}
    passed = 0
    for approval in policy.public_approvals:
        print(f'\n승인 문장 "{approval.text}"')
        extended_text = approval.text + _EXTRA_SENTENCE
        while extended_text in approved_texts:
            extended_text += _EXTRA_SENTENCE
        cases = (
            ("원문 그대로", approval.text, (SecurityGrade.O, False)),
            ("뒤에 문장 추가", extended_text, (None, True)),
        )
        for label, text, expected in cases:
            actual = _classify_text(text, policy)
            if actual == expected:
                passed += 1
                print(f"  [통과] {label} | {_display(*actual)}")
            else:
                print(f"  [실패] {label} | {_display(*actual)}")
                print(f"         기대 결과 | {_display(*expected)}")

    total = len(policy.public_approvals) * 2
    print(f"\n총 {total}건 중 {passed}건 통과, {total - passed}건 실패")
    return int(passed != total)


if __name__ == "__main__":
    raise SystemExit(main())
