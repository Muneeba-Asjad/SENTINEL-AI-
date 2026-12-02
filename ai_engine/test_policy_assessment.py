
import unittest

from ai_engine.policy_assessment import (
    validate_findings,
    build_assessment_summary,
    assess_security_policies,
    print_assessment_report,
)


class TestPolicyAssessment(unittest.TestCase):

    def setUp(self):
        self.findings = [
            {
                "type": "Password",
                "severity": "Critical",
                "risk_score": 95,
                "value": "ExampleSecret123!",
            },
            {
                "type": "Credit Card",
                "severity": "Critical",
                "risk_score": 95,
                "value": "4111111111111111",
            },
            {
                "type": "Email",
                "severity": "Medium",
                "risk_score": 40,
                "value": "example@test.com",
            },
        ]

    def test_validate_findings(self):
        self.assertEqual(validate_findings(self.findings), self.findings)

    def test_invalid_findings_input(self):
        with self.assertRaises(ValueError):
            validate_findings("invalid")

    def test_invalid_finding_record(self):
        with self.assertRaises(ValueError):
            validate_findings([None])

    def test_empty_findings(self):
        result = assess_security_policies([])

        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["summary"]["total_findings"], 0)
        self.assertEqual(result["summary"]["total_violations"], 0)

    def test_assessment_structure(self):
        result = assess_security_policies(self.findings)

        self.assertIn("summary", result)
        self.assertIn("policy_evaluation", result)
        self.assertIn("risk_assessment", result)
        self.assertIn("recommendations", result)

    def test_assessment_status(self):
        result = assess_security_policies(self.findings)

        self.assertEqual(result["status"], "completed")

    def test_summary_fields(self):
        result = assess_security_policies(self.findings)
        summary = result["summary"]

        required_fields = [
            "assessment_status",
            "policy_status",
            "total_findings",
            "total_violations",
            "risk_score",
            "risk_level",
            "recommendation_groups",
        ]

        for field in required_fields:
            self.assertIn(field, summary)

    def test_risk_score_range(self):
        result = assess_security_policies(self.findings)

        score = result["summary"]["risk_score"]

        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 100)

    def test_recommendations_generated(self):
        result = assess_security_policies(self.findings)

        self.assertIsInstance(result["recommendations"], dict)
        self.assertIn(
            "recommendations",
            result["recommendations"]
        )

    def test_policy_violations_are_list(self):
        result = assess_security_policies(self.findings)

        violations = result["policy_evaluation"]["violations"]

        self.assertIsInstance(violations, list)

    def test_privacy_flag(self):
        result = assess_security_policies(self.findings)

        self.assertTrue(result["privacy_safe"])

    def test_sensitive_values_not_exposed_in_summary(self):
        result = assess_security_policies(self.findings)

        summary_text = str(result["summary"])

        self.assertNotIn("ExampleSecret123!", summary_text)
        self.assertNotIn("4111111111111111", summary_text)
        self.assertNotIn("example@test.com", summary_text)

    def test_masking_enabled_option(self):
        result = assess_security_policies(
            self.findings,
            masking_enabled=True
        )

        self.assertEqual(result["status"], "completed")

    def test_build_assessment_summary(self):
        policy_result = {
            "total_findings": 3,
            "total_violations": 2,
            "policy_status": "VIOLATIONS FOUND",
        }

        risk_result = {
            "risk_score": 85,
            "risk_level": "High",
        }

        recommendations = {
            "total_recommendation_groups": 3,
        }

        summary = build_assessment_summary(
            policy_result,
            risk_result,
            recommendations
        )

        self.assertEqual(summary["assessment_status"], "REVIEW_REQUIRED")
        self.assertEqual(summary["risk_score"], 85)
        self.assertEqual(summary["risk_level"], "High")
        self.assertEqual(summary["recommendation_groups"], 3)

    def test_passed_assessment_summary(self):
        policy_result = {
            "total_findings": 0,
            "total_violations": 0,
            "policy_status": "PASSED",
        }

        risk_result = {
            "risk_score": 0,
            "risk_level": "Low",
        }

        recommendations = {
            "total_recommendation_groups": 0,
        }

        summary = build_assessment_summary(
            policy_result,
            risk_result,
            recommendations
        )

        self.assertEqual(summary["assessment_status"], "PASSED")

    def test_generated_timestamp(self):
        result = assess_security_policies(self.findings)

        self.assertIn("generated_at", result)
        self.assertTrue(result["generated_at"])

    def test_disclaimer_present(self):
        result = assess_security_policies(self.findings)

        self.assertIn("disclaimer", result)

    def test_print_assessment_report(self):
        result = assess_security_policies(self.findings)

        # Verify the report function handles a valid result.
        print_assessment_report(result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
