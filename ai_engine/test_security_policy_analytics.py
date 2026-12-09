
import unittest

from ai_engine.security_policy_analytics import (
    safe_number,
    normalize_text,
    analyze_policy_analytics,
    print_policy_analytics
)


class TestSecurityPolicyAnalytics(unittest.TestCase):

    def setUp(self):
        self.policy_result = {
            "total_findings": 4,
            "total_violations": 3,
            "policy_status": "VIOLATIONS FOUND",
            "violations": [
                {
                    "policy": "block_critical_findings",
                    "severity": "Critical",
                    "value": "SECRET_PASSWORD"
                },
                {
                    "policy": "restrict_credentials",
                    "severity": "High"
                },
                {
                    "policy": "restrict_financial_data",
                    "severity": "Medium"
                }
            ]
        }

    def test_safe_number(self):
        self.assertEqual(safe_number(10), 10)
        self.assertEqual(safe_number(-5), 0)
        self.assertEqual(safe_number("invalid"), 0)

    def test_normalize_text(self):
        self.assertEqual(normalize_text("Password"), "Password")
        self.assertEqual(normalize_text(""), "Unknown")
        self.assertEqual(normalize_text(None), "Unknown")

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            analyze_policy_analytics("invalid")

    def test_invalid_violations(self):
        result = dict(self.policy_result)
        result["violations"] = "invalid"

        with self.assertRaises(ValueError):
            analyze_policy_analytics(result)

    def test_total_findings(self):
        result = analyze_policy_analytics(self.policy_result)

        self.assertEqual(
            result["overview"]["total_findings"], 4
        )

    def test_total_violations(self):
        result = analyze_policy_analytics(self.policy_result)

        self.assertEqual(
            result["overview"]["total_violations"], 3
        )

    def test_policy_status(self):
        result = analyze_policy_analytics(self.policy_result)

        self.assertEqual(
            result["overview"]["policy_status"],
            "VIOLATIONS FOUND"
        )

    def test_policy_distribution(self):
        result = analyze_policy_analytics(self.policy_result)

        self.assertEqual(
            result["policy_distribution"]["restrict_credentials"],
            1
        )

    def test_severity_distribution(self):
        result = analyze_policy_analytics(self.policy_result)

        distribution = result["severity_distribution"]

        self.assertEqual(distribution["Critical"], 1)
        self.assertEqual(distribution["High"], 1)
        self.assertEqual(distribution["Medium"], 1)

    def test_highest_severity(self):
        result = analyze_policy_analytics(self.policy_result)

        self.assertEqual(
            result["overview"]["highest_severity"],
            "Critical"
        )

    def test_privacy_safe(self):
        result = analyze_policy_analytics(self.policy_result)

        self.assertTrue(result["privacy_safe"])
        self.assertNotIn("SECRET_PASSWORD", str(result))

    def test_empty_violations(self):
        result = analyze_policy_analytics({
            "total_findings": 0,
            "violations": [],
            "policy_status": "PASSED"
        })

        self.assertEqual(
            result["overview"]["total_violations"], 0
        )

        self.assertEqual(
            result["overview"]["highest_severity"], "None"
        )

        self.assertEqual(
            result["overview"]["policy_status"], "PASSED"
        )

    def test_unknown_status(self):
        result = analyze_policy_analytics({
            "total_findings": 1,
            "violations": [],
            "policy_status": "UNKNOWN VALUE"
        })

        self.assertEqual(
            result["overview"]["policy_status"], "UNKNOWN"
        )

    def test_policies_triggered(self):
        result = analyze_policy_analytics(self.policy_result)

        self.assertEqual(
            result["overview"]["policies_triggered"], 3
        )

    def test_print_analytics(self):
        result = analyze_policy_analytics(self.policy_result)
        print_policy_analytics(result)


if __name__ == "__main__":
    unittest.main()
