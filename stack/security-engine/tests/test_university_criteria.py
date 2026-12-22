"""Small policy-contract consistency checks; not scenario or integration evaluation."""

import unittest
from pathlib import Path

from security_engine.engines.classification.general import matches_general_query
from security_engine.engines.classification.models import (
    ClassificationPolicy,
    ClassificationStatus,
    SecurityGrade,
)
from security_engine.engines.classification.university_criteria import (
    assess_verified_asset,
    assess_verified_general,
    load_criteria_catalog,
)

ENGINE = Path(__file__).resolve().parents[1]
CATALOG = ENGINE / "policies/criteria/university-asset-criteria-v0.3.json"


class TestUniversityCriteria(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = load_criteria_catalog(CATALOG)

    def test_original_rows_and_policy_bindings(self):
        c = self.catalog
        original = [a for a in c.assets if a.source_no is not None]
        self.assertEqual(len(original), 30)
        self.assertEqual(sum(a.team_draft_grade == SecurityGrade.C for a in original), 9)
        self.assertEqual(sum(a.team_draft_grade == SecurityGrade.S for a in original), 13)
        self.assertEqual(sum(a.team_draft_grade == SecurityGrade.O for a in original), 8)
        for profile, name in (
            ("baseline", "university-scholarship-baseline.json"),
            ("team_draft", "university-scholarship-team-draft.json"),
        ):
            policy = ClassificationPolicy.model_validate_json(
                (ENGINE / "policies/classification" / name).read_bytes()
            )
            c.validate_pilot_policy(policy, profile)

    def test_v04_rule_bindings_and_public_grade_aggregate(self):
        catalog = load_criteria_catalog(
            ENGINE / "policies/criteria/university-asset-criteria-v0.4.json"
        )
        for profile, name in (("baseline", "baseline"), ("team_draft", "team-draft")):
            policy = ClassificationPolicy.model_validate_json(
                (ENGINE / f"policies/classification/university-scholarship-{name}-v0.4.json")
                .read_bytes()
            )
            catalog.validate_pilot_policy(policy, profile)
        for asset_id, primary, additional in (
            ("SCH-17", "university-gpa", "university-exam-score"),
            ("SCH-19", "university-scholarship-amount", "university-scholarship-status"),
        ):
            with self.subTest(asset_id=asset_id):
                criterion = catalog.asset(asset_id)
                self.assertEqual(
                    [binding.rule_id for binding in criterion.runtime_bindings],
                    [primary, additional],
                )

        criterion = catalog.asset("ACA-06")
        self.assertEqual(criterion.runtime.kind, "policy_only")
        self.assertEqual(criterion.baseline_grade, SecurityGrade.O)
        required = frozenset(catalog.required_for_asset(criterion, "baseline"))
        result = assess_verified_asset(catalog, "ACA-06", required)
        self.assertEqual(result.recommended_grade, SecurityGrade.O)
        self.assertFalse(result.review_required)
        for fact in ("aggregate_scope_verified", "non_reidentifiable",
                     "official_public_authority_verified"):
            with self.subTest(missing=fact):
                self.assertIn(fact, required)
                result = assess_verified_asset(catalog, "ACA-06", required - {fact})
                self.assertEqual(result.classification_status, ClassificationStatus.UNRESOLVED)
                self.assertIsNone(result.recommended_grade)
                self.assertTrue(result.review_required)

    def test_v04_stated_personal_facts_do_not_require_a_record(self):
        catalog = load_criteria_catalog(
            ENGINE / "policies/criteria/university-asset-criteria-v0.4.json"
        )
        for asset_id in ("ACA-05", "ADM-02", "HR-02", "RES-02", "LIFE-01", "LIFE-02"):
            with self.subTest(asset_id=asset_id):
                criterion = catalog.asset(asset_id)
                self.assertNotIn("completed_record_verified", criterion.required_facts)
                self.assertIn("person_linked", criterion.required_facts)
                required = frozenset(catalog.required_for_asset(criterion, "baseline"))
                result = assess_verified_asset(catalog, asset_id, required)
                self.assertEqual(result.recommended_grade, SecurityGrade.S)
                result = assess_verified_asset(catalog, asset_id, required - {"person_linked"})
                self.assertIsNone(result.recommended_grade)
                self.assertIn("person_linked", result.missing_facts)
        for asset_id in ("SCH-05", "SCH-06", "SCH-09", "SCH-20", "SCH-21", "ADM-01"):
            with self.subTest(document_asset=asset_id):
                self.assertIn(
                    "completed_record_verified", catalog.asset(asset_id).required_facts
                )

    def test_v04_admissions_result_and_applicant_number(self):
        catalog = load_criteria_catalog(
            ENGINE / "policies/criteria/university-asset-criteria-v0.4.json"
        )
        for asset_id, facts in (
            ("ADM-04", ("person_linked", "student_context_verified")),
            ("ADM-05", ("identifier_value_verified", "student_context_verified")),
        ):
            with self.subTest(asset_id=asset_id):
                criterion = catalog.asset(asset_id)
                self.assertEqual(criterion.origin, "extension_proposal")
                self.assertEqual(criterion.runtime.kind, "raw_pattern")
                self.assertEqual(criterion.baseline_grade, SecurityGrade.S)
                self.assertEqual(criterion.team_draft_grade, SecurityGrade.S)
                self.assertEqual(tuple(criterion.required_facts), facts)
                required = frozenset(catalog.required_for_asset(criterion, "baseline"))
                self.assertEqual(
                    assess_verified_asset(catalog, asset_id, required).recommended_grade,
                    SecurityGrade.S,
                )
                for fact in facts:
                    result = assess_verified_asset(catalog, asset_id, required - {fact})
                    self.assertIsNone(result.recommended_grade)
                    self.assertIn(fact, result.missing_facts)
        self.assertEqual(len(catalog.assets), 65)
        self.assertEqual(sum(a.origin == "team_original_30" for a in catalog.assets), 30)

    def test_v04_range_expansion_candidates(self):
        """Provisional IDs from the 12/21 scope table; three gained raw rules on 12/22."""
        catalog = load_criteria_catalog(
            ENGINE / "policies/criteria/university-asset-criteria-v0.4.json"
        )
        expected = {
            "INTL-01": (SecurityGrade.S, SecurityGrade.C, ("identifier_value_verified",)),
            "ETH-01": (SecurityGrade.S, SecurityGrade.S, ("person_linked",)),
            "ACA-07": (
                SecurityGrade.S, SecurityGrade.S, ("person_linked", "student_context_verified")
            ),
            "HR-04": (SecurityGrade.S, SecurityGrade.S, ("person_linked",)),
            "FAC-01": (SecurityGrade.S, SecurityGrade.S, ("person_linked",)),
            "FAC-02": (
                SecurityGrade.S,
                SecurityGrade.S,
                ("nonpublic_work_record", "security_detail_verified"),
            ),
        }
        for asset_id, (baseline, team_draft, facts) in expected.items():
            criterion = catalog.asset(asset_id)
            with self.subTest(asset_id=asset_id):
                self.assertIsNotNone(criterion)
                self.assertEqual(criterion.origin, "extension_proposal")
                self.assertEqual(
                    criterion.runtime.kind,
                    "raw_pattern" if asset_id in ("INTL-01", "ACA-07", "HR-04") else "policy_only",
                )
                self.assertEqual(criterion.baseline_grade, baseline)
                self.assertEqual(criterion.team_draft_grade, team_draft)
                self.assertEqual(tuple(criterion.required_facts), facts)
                self.assertIn("가칭", criterion.exclusion_ko)
            for profile, grade in (("baseline", baseline), ("team_draft", team_draft)):
                required = frozenset(catalog.required_for_asset(criterion, profile))
                with self.subTest(asset_id=asset_id, profile=profile):
                    result = assess_verified_asset(catalog, asset_id, required, profile=profile)
                    self.assertEqual(result.recommended_grade, grade)
                for fact in facts:
                    with self.subTest(asset_id=asset_id, profile=profile, missing=fact):
                        result = assess_verified_asset(
                            catalog, asset_id, required - {fact}, profile=profile
                        )
                        self.assertEqual(
                            result.classification_status, ClassificationStatus.UNRESOLVED
                        )
                        self.assertIsNone(result.recommended_grade)
                        self.assertIn(fact, result.missing_facts)

        # Text-only supplements: evidence requirements stay as they were.
        for asset_id, phrase in (("SCH-03", "지원 조치"), ("ACA-05", "심리검사")):
            with self.subTest(supplemented=asset_id):
                criterion = catalog.asset(asset_id)
                self.assertEqual(tuple(criterion.required_facts), ("person_linked",))
                self.assertIn(phrase, criterion.criterion_ko)
        self.assertIn("HR-04", catalog.asset("HR-03").exclusion_ko)

        self.assertEqual(sum(a.runtime.kind == "policy_only" for a in catalog.assets), 27)
        self.assertEqual(sum(a.runtime.kind != "policy_only" for a in catalog.assets), 38)

    def test_v04_subdivided_criteria(self):
        """12/22 wording split: grades and required facts stay; ADM-07 fills the one gap."""
        catalog = load_criteria_catalog(
            ENGINE / "policies/criteria/university-asset-criteria-v0.4.json"
        )
        person = ("person_linked",)
        student = ("person_linked", "student_context_verified")
        nonpublic = ("nonpublic_work_record",)
        c, s = SecurityGrade.C, SecurityGrade.S
        expected = {
            "SCH-03": (c, person, ("진료·처방", "진단·장애", "검진·접종", "지원 조치")),
            "SCH-04": (c, person, ("소득·재산 금액", "소득 구간", "경제적 어려움")),
            "ACA-02": (s, student, ("제출 여부", "답안·과제 내용", "채점 의견")),
            "ACA-05": (s, person, ("상담 이용 사실", "상담 내용", "위기 판정", "진로 지도")),
            "HR-04": (s, person, ("지원 서류·경력", "채용 심사", "재임용 심사", "위원별 의견")),
            "FIN-01": (s, nonpublic, ("편성·조정안", "예정가격", "공시 전 집행")),
            "RES-01": (s, nonpublic, ("출원 전 발명", "게재 전", "제안서", "협력 기관")),
            "RES-02": (s, person, ("번호 대응표", "가명 번호로 적힌")),
            "ETH-01": (s, person, ("제보자 신원", "참고인 신원과 진술", "조사 진행과 판단")),
        }
        for asset_id, (team_draft, facts, phrases) in expected.items():
            criterion = catalog.asset(asset_id)
            with self.subTest(asset_id=asset_id):
                self.assertEqual(criterion.baseline_grade, s)
                self.assertEqual(criterion.team_draft_grade, team_draft)
                self.assertEqual(tuple(criterion.required_facts), facts)
                parts = criterion.criterion_ko.split("하위 구분:")
                self.assertEqual(len(parts), 2)
                for phrase in phrases:
                    self.assertIn(phrase, parts[1])

        # An unpublished scoring plan names no applicant, so ADM-02 cannot accept it.
        evidence = frozenset(catalog.asset_common_facts) | {
            "nonpublic_work_record", "analysis_complete"
        }
        result = assess_verified_asset(catalog, "ADM-02", evidence)
        self.assertIsNone(result.recommended_grade)
        self.assertIn("person_linked", result.missing_facts)
        self.assertIn("ADM-07", catalog.asset("ADM-02").criterion_ko)

        plan = catalog.asset("ADM-07")
        self.assertEqual(plan.runtime.kind, "policy_only")
        self.assertEqual(tuple(plan.required_facts), nonpublic)
        self.assertIn("가칭", plan.exclusion_ko)
        self.assertEqual(assess_verified_asset(catalog, "ADM-07", evidence).recommended_grade, s)
        result = assess_verified_asset(catalog, "ADM-07", evidence - {"nonpublic_work_record"})
        self.assertIsNone(result.recommended_grade)
        self.assertIn("nonpublic_work_record", result.missing_facts)

    def test_each_asset_requires_each_positive_fact(self):
        c = self.catalog
        for asset in c.assets:
            for profile in ("baseline", "team_draft"):
                facts = frozenset(c.required_for_asset(asset, profile)) | {"analysis_complete"}
                with self.subTest(asset=asset.asset_id, profile=profile):
                    outcome = assess_verified_asset(c, asset.asset_id, facts, profile=profile)
                    self.assertEqual(outcome.classification_status, ClassificationStatus.CLASSIFIED)
                    expected = (
                        asset.baseline_grade if profile == "baseline" else asset.team_draft_grade
                    )
                    self.assertEqual(outcome.recommended_grade, expected)
                    self.assertFalse(outcome.review_required)
                for fact in c.required_for_asset(asset, profile):
                    with self.subTest(asset=asset.asset_id, profile=profile, missing=fact):
                        outcome = assess_verified_asset(
                            c, asset.asset_id, facts - {fact}, profile=profile
                        )
                        self.assertEqual(
                            outcome.classification_status, ClassificationStatus.UNRESOLVED
                        )
                        self.assertIsNone(outcome.recommended_grade)
                        self.assertTrue(outcome.review_required)
                        self.assertIn(fact, outcome.missing_facts)

    def test_protected_partial_analysis_is_not_downgraded(self):
        asset = self.catalog.asset("SCH-03")
        result = assess_verified_asset(
            self.catalog,
            asset.asset_id,
            frozenset(self.catalog.required_for_asset(asset, "baseline")),
        )
        self.assertEqual(result.recommended_grade, SecurityGrade.S)
        self.assertTrue(result.review_required)

    def test_public_anonymous_and_blank_form_are_distinct(self):
        for criterion, distinguishing_fact in (
            ("SCH-27", "official_work_contact_verified"),
            ("SCH-28", "non_reidentifiable"),
            ("SCH-29", "empty_form_verified"),
        ):
            facts = frozenset(
                self.catalog.required_for_asset(self.catalog.asset(criterion), "baseline")
            )
            self.assertIn(distinguishing_fact, facts)
            outcome = assess_verified_asset(self.catalog, criterion, facts - {distinguishing_fact})
            self.assertEqual(outcome.classification_status, ClassificationStatus.UNRESOLVED)

    def test_general_requires_all_facts_and_never_assigns_o(self):
        c = self.catalog
        facts = frozenset(c.general_required_facts)
        for category in c.general_categories:
            with self.subTest(category=category.category):
                result = assess_verified_general(c, category.category, facts)
                self.assertEqual(result.classification_status, ClassificationStatus.GENERAL)
                self.assertIsNone(result.recommended_grade)
                self.assertFalse(result.review_required)
            for fact in c.general_required_facts:
                result = assess_verified_general(c, category.category, facts - {fact})
                self.assertEqual(result.classification_status, ClassificationStatus.UNRESOLVED)
        self.assertEqual(
            assess_verified_general(c, "unknown_category", facts).classification_status,
            ClassificationStatus.UNRESOLVED,
        )
        self.assertEqual(
            assess_verified_asset(c, "UNKNOWN", frozenset()).classification_status,
            ClassificationStatus.UNRESOLVED,
        )

    def test_conflicting_positive_claims_cannot_be_public_or_general(self):
        c = self.catalog
        asset = c.asset("SCH-28")
        public_facts = frozenset(c.required_for_asset(asset, "baseline"))
        self.assertEqual(
            assess_verified_asset(
                c, asset.asset_id, public_facts | {"credential_material_verified"}
            ).classification_status,
            ClassificationStatus.UNRESOLVED,
        )
        self.assertEqual(
            assess_verified_general(
                c, "meal_recommendation", frozenset(c.general_required_facts) | {"person_linked"}
            ).classification_status,
            ClassificationStatus.UNRESOLVED,
        )

    def test_pilot_general_examples_and_contrasts(self):
        for category in self.catalog.general_categories:
            with self.subTest(category=category.category):
                self.assertEqual(
                    matches_general_query(category.positive_case_ko, category.category),
                    category.runtime_grammar,
                )
                self.assertFalse(
                    matches_general_query(category.contrast_case_ko, category.category)
                )
                self.assertFalse(
                    matches_general_query(
                        category.positive_case_ko + " / hidden 12345678", category.category
                    )
                )


if __name__ == "__main__":
    unittest.main()
