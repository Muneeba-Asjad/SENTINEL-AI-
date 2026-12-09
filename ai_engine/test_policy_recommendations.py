
import unittest

from ai_engine.policy_recommendations import (
    safe_text,
    normalize_score,
    get_risk_priority,
    generate_policy_recommendations,
)


class TestPolicyRecommendations(unittest.TestCase):

    def setUp(self):
        self.violations = [
            {
                "policy": "block_critical_findings",
                "severity": "Critical",
                "description": "Critical sensitive data detected",
                "value": "12345-1234567-1",
            },
            {
                "policy": "restrict_credentials",
                "severity": "Critical",
                "description": "Credential exposure detected",
            },
            {
                "policy": "restrict_financial_data",
                "severity": "High",
                "description": "Financial information detected",
            },
        ]

    def test_safe_text(self):
        self.assertEqual(safe_text("Hello"), "Hello")
        self.assertEqual(safe_text(None), "Unknown")
        self.assertEqual(safe_text(""), "Unknown")

    def test_normalize_score(self):
        self.assertEqual(normalize_score(50), 50)
        self.assertEqual(normalize_score(-10), 0)
        self.assertEqual(normalize_score(150), 100)
        self.assertEqual(normalize_score("invalid"), 0)

    def test_risk_priority_critical(self):
        self.assertEqual(get_risk_priority(90), "Critical")

    def test_risk_priority_high(self):
        self.assertEqual(get_risk_priority(70), "High")

    def test_risk_priority_medium(self):
        self.assertEqual(get_risk_priority(40), "Medium")

    def test_risk_priority_low(self):
        self.assertEqual(get_risk_priority(20), "Low")

    def test_invalid_violations_input(self):
        with self.assertRaises(ValueError):
            generate_policy_recommendations("invalid")

    def test_recommendations_generated(self):
        result = generate_policy_recommendations(
            self.violations,
            risk_score=50
        )

        self.assertGreater(
            result["total_recommendation_groups"], 0
        )
        self.assertTrue(result["recommendations"])

    def test_unknown_policy_ignored(self):
        result = generate_policy_recommendations([
            {"policy": "unknown_policy"}
        ])

        self.assertEqual(result["total_policies"], 0)

    def test_duplicate_policies_removed(self):
        violations = [
            {"policy": "block_critical_findings"},
            {"policy": "block_critical_findings"},
        ]

        result = generate_policy_recommendations(violations)

        self.assertEqual(result["total_policies"], 1)

    def test_recommendations_sorted_by_priority(self):
        result = generate_policy_recommendations(self.violations)

        priorities = [
            item["priority"]
            for item in result["recommendations"]
        ]

        order = {
            "Critical": 1,
            "High": 2,
            "Medium": 3,
            "Low": 4,
        }

        values = [order[p] for p in priorities]

        self.assertEqual(values, sorted(values))

    def test_high_risk_adds_overall_recommendation(self):
        result = generate_policy_recommendations(
            self.violations,
            risk_score=80
        )

        self.assertEqual(
            result["recommendations"][0]["policy"],
            "overall_document_risk"
        )

    def test_critical_risk_adds_overall_recommendation(self):
        result = generate_policy_recommendations(
            self.violations,
            risk_score=95
        )

        self.assertEqual(
            result["recommendations"][0]["policy"],
            "overall_document_risk"
        )

    def test_low_risk_does_not_add_overall_recommendation(self):
        result = generate_policy_recommendations(
            self.violations,
            risk_score=50
        )

        policies = [
            item["policy"]
            for item in result["recommendations"]
        ]

        self.assertNotIn("overall_document_risk", policies)

    def test_empty_violations(self):
        result = generate_policy_recommendations([])

        self.assertEqual(result["total_policies"], 0)
        self.assertEqual(result["total_recommendation_groups"], 0)
        self.assertEqual(result["recommendations"], [])

    def test_privacy_flag(self):
        result = generate_policy_recommendations(self.violations)

        self.assertTrue(result["privacy_safe"])

    def test_sensitive_values_not_exposed(self):
        result = generate_policy_recommendations(self.violations)

        report_text = str(result)

        self.assertNotIn("12345-1234567-1", report_text)

    def test_invalid_violation_entries(self):
        result = generate_policy_recommendations([
            None,
            "invalid",
            123,
            {"policy": "block_critical_findings"},
        ])

        self.assertEqual(result["total_policies"], 1)

    def test_score_is_normalized(self):
        result = generate_policy_recommendations(
            self.violations,
            risk_score=150
        )

        self.assertEqual(result["risk_score"], 100)

    def test_disclaimer_present(self):
        result = generate_policy_recommendations(self.violations)

        self.assertIn("disclaimer", result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
