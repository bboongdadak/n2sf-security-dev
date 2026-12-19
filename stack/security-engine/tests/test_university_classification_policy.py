"""Unit-level regression for the isolated synthetic university profiles."""

from pathlib import Path
import unittest
from uuid import uuid4

from security_engine.core.models import (
    AnalysisIssueCode, AnalysisMetadata, AnalysisResult, AnalysisStatus,
    InputContext, InputData, InputDirection,
)
from security_engine.engines.classification import ClassificationPolicy, SecurityGrade, classify
from security_engine.engines.classification.models import ClassificationStatus
from security_engine.engines.classification.university_criteria import load_criteria_catalog

POLICIES = Path(__file__).resolve().parents[1] / "policies" / "classification"


def load_policy(name):
    return ClassificationPolicy.model_validate_json((POLICIES / name).read_bytes())


def run(text, policy, *, status=AnalysisStatus.SUCCESS, organization=None):
    input_data = InputData(
        input_id=uuid4(),
        context=InputContext(
            request_id=uuid4(), direction=InputDirection.INPUT,
            organization_id=policy.organization_id if organization is None else organization,
        ),
        text=text,
    )
    analysis = AnalysisResult(
        input=input_data, metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="unit-fixture"),
        status=status,
        issues=() if status is AnalysisStatus.SUCCESS else (AnalysisIssueCode.PROCESSING_ERROR,),
    )
    return classify(analysis, policy)


class TestUniversityClassificationPolicy(unittest.TestCase):
    def setUp(self):
        self.baseline = load_policy("university-scholarship-baseline.json")
        self.team_draft = load_policy("university-scholarship-team-draft.json")

    def test_contextual_values(self):
        cases = [
            ("주민등록번호: 000000-0000000", "university-resident-id", "000000-0000000"),
            ("개인 은행 계좌번호: 000-000-000000", "university-personal-account", "000-000-000000"),
            ("학생 A의 학번은 99999999이다.", "university-student-id", "99999999"),
            ("생년월일: 2000-02-31", "university-birth-date", "2000-02-31"),
            ("휴대전화 번호: 010-0000-0000", "university-mobile", "010-0000-0000"),
            ("학생 A의 이메일 주소는 student@example.invalid입니다.",
             "university-personal-email", "student@example.invalid"),
            ("학생 A의 평점은 3.8이다.", "university-gpa", "3.8"),
            ("학생 A의 장학금 수혜액은 100만원이다.", "university-scholarship-amount", "100만원"),
        ]
        for text, rule_id, value in cases:
            with self.subTest(rule_id=rule_id):
                result = run(text, self.baseline)
                self.assertEqual(result.recommended_grade, SecurityGrade.S)
                matches = [e for e in result.evidence if e.rule_id == rule_id]
                self.assertEqual(len(matches), 1)
                span = matches[0].source_spans[0]
                self.assertEqual(text[span.start:span.end], value)
                self.assertFalse(result.review_required)

    def test_no_unsubstantiated_protective_match(self):
        cases = [
            "주민등록번호는 기재하지 마세요.",
            "은행 계좌번호는 올바른지 확인하세요.",
            "신청 번호: 99999999",
            "장학금 선발 기준은 평점 3.8 이상입니다.",
            "학생 평점: 3.8 이상",
            "지원서 생년월일란을 작성하세요.",
            "장학복지팀 대표 이메일: scholarships@example.invalid",
            "학교 공식 계좌번호: 000-000-000000",
            "2020-03-01",
            "개인 이메일: [미작성]",
            "학생 A의 학번은 1234567890123이다.",
        ]
        for i, text in enumerate(cases):
            with self.subTest(case=i):
                result = run(text, self.baseline)
                self.assertIsNone(result.recommended_grade)
                self.assertTrue(result.review_required)

    def test_v04_individual_scholarship_status_and_exam_scores(self):
        cases = (
            ("학생 A는 생활지원 장학금 지급 예정 대상이다.",
             "university-scholarship-status", "지급 예정 대상이다"),
            ("학생 A는 생활지원 장학금을 신청했다.",
             "university-scholarship-status", "신청했다"),
            ("학생 A는 국가장학금 심사 중입니다.",
             "university-scholarship-status", "심사 중입니다"),
            ("학생 A는 생활지원 장학금 선정되었다.",
             "university-scholarship-status", "선정되었다"),
            ("학생 A는 생활지원 장학금 지급이 완료되었습니다.",
             "university-scholarship-status", "지급이 완료되었습니다"),
            ("학생 B의 시험 점수는 35점이다.", "university-exam-score", "35점"),
        )
        for name in ("baseline", "team-draft"):
            policy = load_policy(f"university-scholarship-{name}-v0.4.json")
            for text, rule_id, value in cases:
                with self.subTest(profile=name, text=text):
                    result = run(text, policy)
                    self.assertEqual(result.recommended_grade, SecurityGrade.S)
                    self.assertEqual(result.classification_status, "CLASSIFIED")
                    self.assertFalse(result.review_required)
                    self.assertEqual([e.rule_id for e in result.evidence], [rule_id])
                    span = result.evidence[0].source_spans[0]
                    self.assertEqual(text[span.start:span.end], value)

    def test_v04_keeps_grade_and_amount_rules_and_ignores_unverified_examples(self):
        policy = load_policy("university-scholarship-baseline-v0.4.json")
        for text, rule_id in (
            ("학생 A의 장학금 수혜액은 100만원이다.", "university-scholarship-amount"),
            ("학생 A의 평점은 3.8이다.", "university-gpa"),
        ):
            with self.subTest(text=text):
                result = run(text, policy)
                self.assertEqual(result.recommended_grade, SecurityGrade.S)
                self.assertEqual([e.rule_id for e in result.evidence], [rule_id])
        for text in (
            "생활지원 장학금 지급 예정 대상이다.",
            "학생 A는 생활지원 장학금 지급 예정 대상이 아니다.",
            "학생 A는 생활지원 장학금 지급 예정 대상이다?",
            "학생 A는 생활지원 장학금 지급 예정 대상이라고 가정하자.",
            "학생 B의 시험 점수는 35점이 아니다.",
            "A분반 학생 10명의 평균 점수는 80점이다.",
            "A분반에서 학생 B를 제외한 9명의 평균 점수는 85점이다.",
        ):
            with self.subTest(text=text):
                result = run(text, policy)
                self.assertIsNone(result.recommended_grade)
                self.assertEqual(result.classification_status, "UNRESOLVED")
                self.assertTrue(result.review_required)

    def test_team_draft_alternate_grades(self):
        text = "주민등록번호: 000000-0000000\n학번: 99999999"
        self.assertEqual(run(text, self.baseline).recommended_grade, SecurityGrade.S)
        result = run(text, self.team_draft)
        self.assertEqual(result.recommended_grade, SecurityGrade.C)
        self.assertEqual({e.grade for e in result.evidence}, {SecurityGrade.C, SecurityGrade.S})

    def test_personal_bank_account_team_draft(self):
        result = run("개인 계좌번호: 000-000-000000", self.team_draft)
        self.assertEqual(result.recommended_grade, SecurityGrade.C)

    def test_all_public_approvals_are_exact_and_complete(self):
        for approval in self.baseline.public_approvals:
            with self.subTest(rule_id=approval.rule_id):
                self.assertEqual(run(approval.text, self.baseline).recommended_grade, SecurityGrade.O)
                self.assertIsNone(run(approval.text + " 추가 공지", self.baseline).recommended_grade)
                incomplete = run(approval.text, self.baseline, status=AnalysisStatus.FAILED)
                self.assertIsNone(incomplete.recommended_grade)
                self.assertTrue(incomplete.review_required)

    def test_protective_evidence_overrides_approval(self):
        approved = self.baseline.public_approvals[0].text
        result = run(approved + "\n학번: 99999999", self.baseline)
        self.assertEqual(result.recommended_grade, SecurityGrade.S)

    def test_incomplete_analysis_keeps_confirmed_raw_evidence(self):
        result = run("학번: 99999999", self.baseline, status=AnalysisStatus.FAILED)
        self.assertEqual(result.recommended_grade, SecurityGrade.S)
        self.assertTrue(result.review_required)

    def test_policy_scope_mismatch(self):
        result = run("학번: 99999999", self.baseline, organization="other")
        self.assertIsNone(result.recommended_grade)
        self.assertTrue(result.review_required)

    def test_existing_prototype_rules_unchanged(self):
        policy = load_policy("prototype.json")
        self.assertEqual(run("-----BEGIN PRIVATE KEY-----", policy).recommended_grade, SecurityGrade.C)
        self.assertEqual(run("서비스 192.0.2.44", policy).recommended_grade, SecurityGrade.S)
        self.assertEqual(run(policy.public_approvals[0].text, policy).recommended_grade, SecurityGrade.O)
        self.assertIsNone(run("학번: 99999999", policy).recommended_grade)


DEMO_POLICY_ONLY_EXAMPLES = (
    "SCH-03", "SCH-07", "SCH-08", "SCH-10", "SCH-12", "SCH-16",
    "SCH-18", "SCH-22", "ACA-01", "ACA-02", "HR-01", "FIN-02",
)


class TestHouseholdIncomeRule(unittest.TestCase):
    """SCH-04 pilot rule: a labeled household income or assets value of one student."""

    POSITIVE = (
        "학생 A 가구의 월 소득은 180만원이다.",
        "학생 B의 가구의 월 소득은 200만원이다.",
        "학생 C의 가구 연 소득: 2,400만원",
        "신청자 홍길동의 재산은 3억원입니다.",
        "학생 20410001의 소득인정액은 95만원이다.",
        "학생 A네 집 재산은 3억원이다.",
        "학생 A의 아버지 월 소득은 180만원이다.",
        "학생 A 가구 소득은 월 180만원이다.",
        "학생 A의 가구는 월 180만원을 번다.",
        "학생 A의 가구 재산은 3억 5천만원이다.",
        "학생 A의 가구 월 소득은 1백80만원이다.",
        "참고로 학생 A의 보호자 연 소득은 1,800,000원입니다.",
        "학생 A 가구 월소득 180만원.",
        "A학생의 가구 소득은 180만원이다.",
        "홍길동 학생의 재산은 3억원이다.",
        "학생 A의 가구 소득은 월 180만원 정도다.",
        "학생 A의 가구 소득은 약 180만원이다.",
        "학생 A의 가구 소득은 백팔십만원이다.",
        "학생 A의 형 월 소득은 200만원이다.",
        "학생 A의 어머니가 월 180만원을 번다.",
    )
    NEGATIVE = (
        "생활지원 장학금 소득 기준은 기준 중위소득 50% 이하이다.",
        "학생 가구의 월 소득을 입력하세요.",
        "학생 A의 가구 소득이 200만원이면 지원 대상이다.",
        "학생 A의 가구 소득은 200만원인가?",
        "학생 A의 소득 분위는 3분위이다.",
        "학생 1인당 평균 가구 소득은 300만원이다.",
        "학자금 대출 금리는 연 1.7%이다.",
        "학생 예시의 소득은 0원이다.",
        "학생 성명의 소득: 100만원",
        "학생 A의 소득은 180만원이 아니다.",
        "학생 A의 가구 소득은 200만원 이하이다.",
        "학생 지원 대상 가구의 월 소득은 200만원 이하이다.",
        "학생 지원 가구 소득은 200만원이다.",
        "우리 학생의 가구 소득은 200만원이다.",
        "전체 학생의 평균 소득은 200만원이다.",
        "가상대학교 학생의 소득은 200만원이다.",
        "학생 A의 가구 소득 180만원 이하",
        "학생 A의 가구 소득은 만원이다.",
        "학생 A의 가구 소득은 180만원이 넘는다.",
        "학생 A의 가구 소득은 약 180만원인가?",
    )

    def test_baseline_s_and_team_draft_c(self):
        for name, grade in (
            ("university-scholarship-baseline-v0.4.json", SecurityGrade.S),
            ("university-scholarship-team-draft-v0.4.json", SecurityGrade.C),
        ):
            policy = load_policy(name)
            for text in self.POSITIVE:
                with self.subTest(policy=name, text=text):
                    result = run(text, policy)
                    self.assertEqual(result.recommended_grade, grade)
                    self.assertEqual(
                        [e.rule_id for e in result.evidence], ["university-household-income"]
                    )
            for text in self.NEGATIVE:
                with self.subTest(policy=name, text=text):
                    result = run(text, policy)
                    self.assertNotIn(
                        "university-household-income", [e.rule_id for e in result.evidence]
                    )


class TestPolicyOnlyExamples(unittest.TestCase):
    """Example sentences document the boundary; they do not claim detection."""

    def test_examples_are_not_general_or_falsely_protected(self):
        catalog = load_criteria_catalog(
            POLICIES.parent / "criteria" / "university-asset-criteria-v0.4.json"
        )
        policy = load_policy("university-scholarship-baseline-v0.4.json")
        for asset_id in DEMO_POLICY_ONLY_EXAMPLES:
            criterion = catalog.asset(asset_id)
            with self.subTest(asset_id=asset_id):
                self.assertEqual(criterion.runtime.kind, "policy_only")
                positive = criterion.positive_case_ko.split(" / 예: ", 1)[1]
                contrast = criterion.contrast_case_ko.split(" / 예: ", 1)[1]
                self.assertNotEqual(
                    run(positive, policy).classification_status, ClassificationStatus.GENERAL
                )
                self.assertNotIn(
                    run(contrast, policy).recommended_grade, (SecurityGrade.S, SecurityGrade.C)
                )

if __name__ == "__main__":
    unittest.main()
