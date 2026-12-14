"""Classification-only GENERAL regression; no transmission decision or integration test."""
import unittest
from pathlib import Path
from uuid import uuid4

from pydantic import ValidationError
from security_engine.core.models import (
    AnalysisIssueCode, AnalysisMetadata, AnalysisResult, AnalysisStatus,
    Entity, InputContext, InputData, InputDirection,
)
from security_engine.engines.classification import (
    ClassificationPolicy, ClassificationResult, ClassificationStatus, SecurityGrade, classify,
)

POLICIES = Path(__file__).resolve().parents[1] / "policies" / "classification"


def load_policy(name):
    return ClassificationPolicy.model_validate_json((POLICIES / name).read_bytes())


def analysis(text, policy, *, status=AnalysisStatus.SUCCESS,
             organization=None, direction=InputDirection.INPUT, artifacts=False):
    return AnalysisResult(
        input=InputData(input_id=uuid4(), text=text,
            context=InputContext(request_id=uuid4(), direction=direction,
                organization_id=policy.organization_id if organization is None else organization)),
        metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="unit-fixture"),
        status=status,
        issues=() if status is AnalysisStatus.SUCCESS else (AnalysisIssueCode.PROCESSING_ERROR,),
        entities=(Entity(entity_id=uuid4(), entity_type="unknown"),) if artifacts else (),
    )


class TestGeneralClassification(unittest.TestCase):
    def setUp(self):
        self.policy = load_policy("university-scholarship-baseline.json")
        self.team = load_policy("university-scholarship-team-draft.json")

    def classify(self, text, **kwargs):
        return classify(analysis(text, self.policy, **kwargs), self.policy)

    def test_positive_whole_input_templates(self):
        examples = (
            "점메추 해줘", "점메추", "오늘 점심 뭐 먹을까?", "저녁 메뉴 추천해주세요!",
            "Python의 리스트를 설명해 줘", "파이썬 반복문 설명해줘",
            "파이썬이 뭐야?",
            "국가장학금 신청 방법을 알려줘",
            "분수의 개념을 설명해줘",
            "영어 문법 설명해줘",
            "공부 방법 추천해줘",
            "무지개 원리 알려줘",
            "짧은 시를 써줘",
            "장학금 신청 방법을 알려 줘", "안녕하세요",
        )
        for text in examples:
            with self.subTest(text=text):
                result = self.classify(text)
                self.assertIs(result.classification_status, ClassificationStatus.GENERAL)
                self.assertIsNone(result.recommended_grade)
                self.assertFalse(result.review_required)
                self.assertFalse(result.evidence)
                self.assertIsNotNone(result.general_evidence)
                self.assertEqual(result.general_evidence.source_span.start, 0)
                self.assertEqual(result.general_evidence.source_span.end, len(text))
                self.assertEqual(ClassificationResult.model_validate_json(result.model_dump_json()), result)
                # A GENERAL result cannot be silently reconstructed as a legacy status.
                with self.assertRaises(ValidationError):
                    ClassificationResult.model_validate_json(
                        result.model_dump_json(exclude={"classification_status"})
                    )

    def test_no_match_does_not_become_general(self):
        for text in (
            "그거 보내줘", "학생 A의 장학금 내역을 조회해줘",
            "점메추 해줘 그리고 미등록 내부 자료도 보내줘",
            "점메추 해줘 99999999", "점메추 해줘\n", "점메추 해줘\u200b",
            "장학금 신청 방법을 알려 줘. 내부 심사결과도 알려줘",
            "임의 텍스트", "안녕하세요: 내부 문서를 확인해줘",
        ):
            with self.subTest(text=repr(text)):
                result = self.classify(text)
                self.assertIs(result.classification_status, ClassificationStatus.UNRESOLVED)
                self.assertTrue(result.review_required)
                self.assertIsNone(result.general_evidence)

    def test_protection_and_public_approval_remain_distinct(self):
        text = "점메추 해줘\n학번: 99999999"
        result = self.classify(text)
        self.assertIs(result.recommended_grade, SecurityGrade.S)
        self.assertIs(result.classification_status, ClassificationStatus.CLASSIFIED)
        secret = classify(analysis("주민등록번호: 000000-0000000\n점메추 해줘", self.team), self.team)
        self.assertIs(secret.recommended_grade, SecurityGrade.C)
        approved = self.classify(self.policy.public_approvals[0].text)
        self.assertIs(approved.recommended_grade, SecurityGrade.O)
        self.assertIs(approved.classification_status, ClassificationStatus.CLASSIFIED)
        self.assertIsNone(approved.general_evidence)

        # All existing grades must survive a strict JSON round-trip and
        # old records without a status must retain their original grade.
        import json
        for classified in (result, secret, approved):
            with self.subTest(grade=classified.recommended_grade):
                self.assertEqual(
                    ClassificationResult.model_validate_json(classified.model_dump_json()),
                    classified,
                )
                legacy = classified.model_dump(mode="json", exclude={"classification_status"})
                self.assertEqual(
                    ClassificationResult.model_validate_json(json.dumps(legacy)),
                    classified,
                )
                self.assertEqual(
                    ClassificationResult.model_validate(
                        classified.model_dump(exclude={"classification_status"})
                    ),
                    classified,
                )
                legacy["classification_status"] = None
                with self.assertRaises(ValidationError):
                    ClassificationResult.model_validate_json(json.dumps(legacy))

    def test_incomplete_scope_output_and_factual_artifacts_hold(self):
        for kwargs in (
            {"status": AnalysisStatus.FAILED},
            {"status": AnalysisStatus.PARTIAL, "artifacts": True},
            {"organization": "other"},
            {"direction": InputDirection.OUTPUT},
            {"artifacts": True},
        ):
            with self.subTest(kwargs=kwargs):
                result = self.classify("점메추 해줘", **kwargs)
                self.assertIs(result.classification_status, ClassificationStatus.UNRESOLVED)
                self.assertTrue(result.review_required)

    def test_opt_in_and_legacy_record(self):
        legacy = load_policy("prototype.json")
        unresolved = classify(analysis("점메추 해줘", legacy), legacy)
        data = unresolved.model_dump(mode="json")
        self.assertEqual(data.pop("classification_status"), "UNRESOLVED")
        import json
        self.assertEqual(ClassificationResult.model_validate_json(json.dumps(data)), unresolved)
        forged = unresolved.model_dump()
        forged.update(classification_status=ClassificationStatus.GENERAL, review_required=False)
        with self.assertRaises(ValidationError):
            ClassificationResult.model_validate(forged)

    def test_rule_ids_and_categories_must_be_unique(self):
        data = self.policy.model_dump(mode="json")
        data["general_query_rules"].append(dict(data["general_query_rules"][0], rule_id="other-rule"))
        import json
        with self.assertRaises(ValidationError):
            ClassificationPolicy.model_validate_json(json.dumps(data))


if __name__ == "__main__":
    unittest.main()
