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
