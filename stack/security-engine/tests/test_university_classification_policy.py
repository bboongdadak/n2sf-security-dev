"""Unit-level regression for the isolated synthetic university profiles."""

from pathlib import Path
import time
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


POLICY_ONLY_EXAMPLES = ("SCH-10", "ADM-07", "ETH-01", "FAC-01", "FAC-02")

# 12/22: promoted from policy_only to raw rules (only person_linked / identifier facts needed).
PROMOTED_EXAMPLES = (
    "SCH-03", "SCH-07", "SCH-08", "SCH-12", "SCH-16", "SCH-18", "SCH-22",
    "ACA-01", "ACA-02", "ACA-05", "ACA-07", "HR-01", "HR-04", "FIN-02", "INTL-01",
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
        for asset_id in POLICY_ONLY_EXAMPLES:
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


class TestPromotedSentenceRules(unittest.TestCase):
    """12/22 rules: one marked person plus a closed expression, also before a same-line request."""

    POSITIVE = (
        ("학생 김가상은 우울증 진단을 받았는데 교수님께 보낼 메일을 써줘.", "SCH-03"),
        ("교직원 C는 고혈압으로 치료받고 있습니다. 병가 안내문 써줘", "SCH-03"),
        ("학생 B의 학자금 대출은 1,200만원 남았어. 안내문 써줘", "SCH-07"),
        ("신청자 이가상의 대출 잔액이 300만원인데 상환 계획을 짜줘", "SCH-07"),
        ("학생 C는 북한이탈주민이야. 장학 안내 써줘", "SCH-08"),
        ("가상경영과 2학년 학생 D에게 보낼 메일을 써줘", "SCH-12"),
        ("학생 박가상은 컴퓨터공학과 4학년입니다. 추천서 부탁해", "SCH-12"),
        ("학생 B의 집 주소는 가상시 가상구 가상로 25이야. 우편 라벨 만들어줘", "SCH-16"),
        ("학생 C는 작년에 자퇴했다. 재입학 안내 메일 써줘", "SCH-18"),
        ("김가상 학생은 현재 휴학 중인데 복학 안내를 써줘", "SCH-18"),
        ("학생 D는 이번 달 국가근로 40시간을 했어. 확인서 써줘", "SCH-22"),
        ("학생 B가 세 번 지각했어. 안내 메일 써줘", "ACA-01"),
        ("학생 정가상은 출석률이 60%입니다. 경고문 써줘", "ACA-01"),
        ("학생 C는 중간 과제를 제출하지 않았다. 독촉 메일 써줘", "ACA-02"),
        ("학생 D는 심리상담을 5회 받았어. 정리해줘", "ACA-05"),
        ("학생 최가상은 정학 처분을 받았습니다. 통지서 써줘", "ACA-07"),
        ("학생 B는 학사경고 대상이야. 면담 안내 써줘", "ACA-07"),
        ("지원자 C는 예비 3번이야. 안내 문자 써줘", "ADM-04"),
        ("지원자 정가상은 수시에서 불합격했다. 안내문 써줘", "ADM-04"),
        ("수험번호: 20419999 지원자에게 보낼 답변 써줘", "ADM-05"),
        ("직원 D의 연봉은 4,800만원이야. 협상 메일 써줘", "HR-01"),
        ("김가상 교수의 월급은 600만원입니다. 표로 만들어줘", "HR-01"),
        ("직원 E는 감봉 처분을 받았어. 통지서 써줘", "HR-02"),
        ("교직원 F의 근무평정은 C등급이다. 의견 써줘", "HR-02"),
        ("채용 지원자 D의 면접 점수는 88점이야. 총평 써줘", "HR-04"),
        ("학생 C는 등록금을 아직 안 냈어. 문자 써줘", "FIN-02"),
        ("학생 B의 등록금 환불액은 120만원이다. 안내 써줘", "FIN-02"),
        ("학생 D는 기숙사 301호에 살아. 안내문 써줘", "LIFE-01"),
        ("외국인등록번호: 000000-5000000 서류 확인 메일 써줘", "INTL-01"),
        ("교직원 C의 여권번호 M12345678 로 항공권 요청서 써줘", "INTL-01"),
        ("학생 김가상의 기말고사 점수는 72점이야. 피드백 써줘", "SCH-17"),
        ("학생 C는 중간고사에서 41점을 받았는데 격려 메일 써줘", "SCH-17"),
        ("학생 B의 학점은 3.2야. 추천서 써줘", "SCH-17"),
        ("학생 이가상은 국가장학금을 받았어. 축하 메일 써줘", "SCH-19"),
        ("학생 D는 성적우수 장학금에 선정됐는데 안내문 써줘", "SCH-19"),
        ("학생 C의 휴대폰은 010-0000-0000이야. 문자 써줘", "SCH-14"),
        ("비밀번호는 Synthetic-Pass-0000! 인데 로그인이 안 돼", "IT-02"),
        ("api_key=SYNTHETICKEY0000000000000000 이거 왜 안 돼?", "IT-02"),
        ("학생 A는 공황장애 진단을 받고 치료 중이다. 메일을 써줘.", "SCH-03"),
        ("학생 A는 생활지원 장학금 지급 예정 대상이다. 통지서를 써줘.", "SCH-19"),
        ("학생 A에게 생활지원 장학금을 지급할 예정이다. 통지서를 써줘.", "SCH-19"),
        ("학생 B의 시험 점수는 35점이다. 피드백을 써줘.", "SCH-17"),
        ("통지서를 써줘. 학생 B는 시험에서 35점을 받았다.", "SCH-17"),
        ("학생 A 주민번호 000000-0000000 확인했어. 확인문을 써줘.", "SCH-01"),
        ("학생 A 가상은행 000-000-000000으로 입금하면 돼.", "SCH-02"),
        ("학생 A 학번은 9 9 9 9 9 9 9 9 이야.", "SCH-11"),
        ("학생 A의 가구 소득은 180만원인데 추천서를 써줘.", "SCH-04"),
        ("가상민, 가상공학과, 100만원", "SCH-12"),
        ("토큰이 SYNTHETIC-NOT-A-REAL-TOKEN-0000 인데 왜 401이 나와?", "IT-02"),
    )
    NEGATIVE = (
        "학생 상담은 심리상담을 받고 싶을 때 신청할 수 있다.",
        "학생 대부분은 휴학 중이 아니다.",
        "학생 전원은 재학 중이어야 한다.",
        "학생이 휴학 중이면 장학금을 받을 수 없다.",
        "학생이 3회 결석하면 경고를 받는다.",
        "학생 A가 휴학 중이면 어떻게 해야 해?",
        "학생 A는 휴학 중이 아니다.",
        "지원자는 예비 번호를 확인하세요.",
        "합격자는 등록금을 납부해야 한다.",
        "불합격 통지서 양식을 만들어줘.",
        "수험번호는 8자리입니다. 안내문 써줘",
        "여권번호는 영문 1자와 숫자 8자리로 구성된다.",
        "여권번호를 입력하세요.",
        "외국인등록번호 발급 절차를 알려줘.",
        "교수 월급은 보통 얼마야?",
        "신입 직원의 초봉은 3,500만원입니다. 공고 문구로 바꿔줘.",
        "직원 평균 연봉은 5,000만원이다.",
        "직원이 음주운전을 하면 정직 처분을 받는다.",
        "컴퓨터공학과 4학년 학생을 모집합니다.",
        "가상경영과 2학년 학생에게 보낼 공지 써줘.",
        "학생 기숙사 301호는 휴게실이다.",
        "기숙사 주소는 가상시 대학로 1이다.",
        "우울증 진단을 받으려면 어디로 가야 해?",
        "북한이탈주민 학생 장학금 모집을 안내합니다.",
        "학생 1인당 학자금 대출은 평균 500만원이다.",
        "학생 지원금은 100만원이다.",
        "과제를 제출하지 않으면 0점 처리된다.",
        "시험에서 60점을 받으면 통과한다.",
        "비밀번호는 8자 이상이어야 합니다.",
        "API 키가 뭐야?",
        "토큰이 만료되면 어떻게 해?",
        "소설 주인공이 감봉 처분을 받는 장면을 써줘.",
        "학생 유형은 재학 중인 학생과 휴학 중인 학생으로 나뉜다.",
        "학생 A의 시험 점수는 몇 점이야?",
        "학생 A가 휴학했다면 어떻게 처리해?",
        "학생 A가 휴학했다고 가정하자.",
        "학생 A는 휴학 중이 아닌데 안내문 써줘.",
        "학생 A가 휴학 중인지 확인하는 방법 알려줘.",
        "학생 A는 휴학 중이다?",
        "학생 A는 시험에서 35점을 받았다?",
        "학생 A가 시험에서 35점을 받았다면 어떻게 해?",
        "학생 A의 시험 점수는 35점이 아니야.",
        "학생 B의 시험 점수는 35점이라고 가정하자.",
        "학생 A에게 장학금을 지급할 예정이 아니다.",
        "학생 A는 장학금을 신청하지 않았다.",
        "학생 A는 심리상담을 받지 않았다.",
        "학생 A는 상담을 받고 싶어한다.",
        "직원 C는 징계 처분을 받지 않았다.",
        "직원 C는 서버 장애 진단을 했다.",
        "학생 A는 우울증 진단을 받지 않았다.",
        "학생 A는 결석을 한 번도 안 했다.",
        "지원자 B가 합격하면 연락해줘.",
        "지원자 B의 합격 여부를 알려줘.",
        "학생 여러분은 과제를 제출했다면 확인하세요.",
        "학생 이용자는 휴학 중이다.",
        "학생 전용 기숙사 301호로 배정됐다.",
        "학생회 임원은 등록금을 납부했다.",
        "학생 상담실은 가상로 12에 있다.",
        "대학 본관 주소: 가상시 가상로 12",
        "학생 지원팀은 컴퓨터공학과 4학년이다.",
        "학과별 정원, 컴퓨터공학과, 40명",
        "현수막, 디자인학과, 10만원",
        "이동식, 검사결과, 양호",
        "장비명, 물리학과, 3대",
        "전공자, 가상공학과, 12명",
        "성명, 학과, 지급액",
        "담당자, 학생복지과, 내선 100",
        "신청일, 가상공학과, 3월",
        "수험번호 20410001번부터 20410100번까지는 1고사장입니다.",
        "학번은 8자리 숫자이다.",
        "토큰은 32자리여야 합니다.",
        "token = get_token_from_environment_variable()",
        "password: 8자 이상",
        "비밀번호: ********",
        "비밀번호는 https://example.invalid/reset1 에서 바꾸세요",
        "교수 정가상은 공개 강연을 했다.",
        "교수 연구년은 1년이다.",
        "직원 연봉은 3,000만원이다.",
        "연구직 지원자는 합격하면 연락을 받는다.",
        "학생 A와 학생 B를 예시로 든 가상의 문제를 만들어줘.",
        "전화번호: 02-000-0000",
        "장학복지팀 연락처: 02-000-0000",
        "대학원생 등록금은 400만원이다.",
        "학생 1인당 등록금은 400만원이다.",
        "학생 성적은 중요하다.",
        "학생 조사는 5회 결석한 학생이 대상이다.",
        "학생 이동은 자제해 주세요.",
        "학생 주차장은 기숙사 1동 옆이다.",
    )

    @classmethod
    def setUpClass(cls):
        cls.catalog = load_criteria_catalog(
            POLICIES.parent / "criteria" / "university-asset-criteria-v0.4.json"
        )
        cls.asset_by_rule = {
            binding.rule_id: asset
            for asset in cls.catalog.assets for binding in asset.runtime_bindings
        }

    def test_positive_sentences_use_the_catalog_grade(self):
        for name, field in (
            ("baseline", "baseline_grade"), ("team-draft", "team_draft_grade"),
        ):
            policy = load_policy(f"university-scholarship-{name}-v0.4.json")
            for text, asset_id in self.POSITIVE:
                with self.subTest(policy=name, text=text):
                    result = run(text, policy)
                    grades = {
                        self.asset_by_rule[e.rule_id].asset_id: e.grade for e in result.evidence
                    }
                    self.assertEqual(
                        grades.get(asset_id), getattr(self.catalog.asset(asset_id), field)
                    )
                    self.assertFalse(result.review_required)

    def test_negative_sentences_stay_unprotected(self):
        policy = load_policy("university-scholarship-baseline-v0.4.json")
        for text in self.NEGATIVE:
            with self.subTest(text=text):
                self.assertEqual(run(text, policy).evidence, ())

    def test_catalog_examples_of_promoted_assets(self):
        policy = load_policy("university-scholarship-baseline-v0.4.json")
        for asset_id in PROMOTED_EXAMPLES:
            criterion = self.catalog.asset(asset_id)
            with self.subTest(asset_id=asset_id):
                self.assertEqual(criterion.runtime.kind, "raw_pattern")
                positive = criterion.positive_case_ko.split(" / 예: ", 1)[1]
                contrast = criterion.contrast_case_ko.split(" / 예: ", 1)[1]
                self.assertIn(
                    criterion.runtime.rule_id, [e.rule_id for e in run(positive, policy).evidence]
                )
                self.assertEqual(run(contrast, policy).evidence, ())

    def test_long_inputs_finish_quickly(self):
        policy = load_policy("university-scholarship-baseline-v0.4.json")
        for text in ("학생 A는 " + "가나 " * 4000, "학생 A의 " * 3000, "학번 " + "9 " * 9000):
            with self.subTest(length=len(text)):
                started = time.monotonic()
                run(text, policy)
                self.assertLess(time.monotonic() - started, 5)


if __name__ == "__main__":
    unittest.main()
