
import unittest

from ai_engine.policy_assessment import assess_security_policies
from ai_engine.policy_dashboard import analyze_policy_dashboard


class TestPolicyDashboardIntegration(unittest.TestCase):

    def setUp(self):
        self.findings = [
            {
                "type": "Password",
                "severity": "Critical",
                "risk_score": 95,
                "value": "TestSecret123!",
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
                "value": "test@example.com",
            },
        ]

    def run_pipeline(self, findings):
        assessment = assess_security_policies(
            findings,
            masking_enabled=False
        )

        return analyze_policy_dashboard(assessment)

    def test_complete_pipeline(self):
        dashboard = self.run_pipeline(self.findings)

        self.assertEqual(
            dashboard["dashboard_status"],
            "completed"
        )

    def test_dashboard_contains_overview(self):
        dashboard = self.run_pipeline(self.findings)

        self.assertIn("overview", dashboard)

    def test_dashboard_contains_risk_indicator(self):
        dashboard = self.run_pipeline(self.findings)

        self.assertIn("risk_indicator", dashboard)

    def test_findings_count(self):
        dashboard = self.run_pipeline(self.findings)

        self.assertEqual(
            dashboard["overview"]["total_findings"],
            3
        )

    def test_risk_score_valid(self):
        dashboard = self.run_pipeline(self.findings)

        score = dashboard["risk_indicator"]["score"]

        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 100)

    def test_policy_distribution_available(self):
        dashboard = self.run_pipeline(self.findings)

        self.assertIsInstance(
            dashboard["policy_distribution"],
            dict
        )

    def test_severity_distribution_available(self):
        dashboard = self.run_pipeline(self.findings)

        self.assertIsInstance(
            dashboard["severity_distribution"],
            dict
        )

    def test_recommendations_count(self):
        dashboard = self.run_pipeline(self.findings)

        self.assertGreaterEqual(
            dashboard["overview"]["recommendation_groups"],
            0
        )

    def test_sensitive_values_not_exposed(self):
        dashboard = self.run_pipeline(self.findings)

        dashboard_text = str(dashboard)

        self.assertNotIn("TestSecret123!", dashboard_text)
        self.assertNotIn("4111111111111111", dashboard_text)
        self.assertNotIn("test@example.com", dashboard_text)

    def test_empty_document_pipeline(self):
        dashboard = self.run_pipeline([])

        self.assertEqual(
            dashboard["overview"]["total_findings"],
            0
        )

        self.assertEqual(
            dashboard["overview"]["total_violations"],
            0
        )

        self.assertEqual(
            dashboard["overview"]["security_status"],
            "SECURE"
        )

    def test_privacy_flag(self):
        dashboard = self.run_pipeline(self.findings)

        self.assertTrue(dashboard["privacy_safe"])

    def test_dashboard_disclaimer(self):
        dashboard = self.run_pipeline(self.findings)

        self.assertIn("disclaimer", dashboard)

    def test_generated_timestamp(self):
        dashboard = self.run_pipeline(self.findings)

        self.assertTrue(dashboard["generated_at"])

    def test_invalid_pipeline_input(self):
        with self.assertRaises(ValueError):
            assess_security_policies("invalid")

    def test_dashboard_timestamp_format(self):
        from datetime import datetime

        dashboard = self.run_pipeline(self.findings)

        timestamp = dashboard["generated_at"]

        parsed = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

        self.assertIsNotNone(parsed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
