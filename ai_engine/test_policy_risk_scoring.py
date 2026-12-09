
import unittest

from ai_engine.policy_risk_scoring import (
    SEVERITY_WEIGHTS,
    safe_number,
    normalize_severity,
    calculate_policy_risk,
    print_policy_risk_report
)


class TestPolicyRiskScoring(unittest.TestCase):

    def setUp(self):
        self.violations = [
            {
                "policy": "block_critical_findings",
                "severity": "Critical"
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

    def test_severity_weights(self):
        self.assertEqual(SEVERITY_WEIGHTS["CRITICAL"], 40)
        self.assertEqual(SEVERITY_WEIGHTS["HIGH"], 25)
        self.assertEqual(SEVERITY_WEIGHTS["MEDIUM"], 15)
        self.assertEqual(SEVERITY_WEIGHTS["LOW"], 5)

    def test_safe_number(self):
        self.assertEqual(safe_number(10), 10)
        self.assertEqual(safe_number(-5), 0)
        self.assertEqual(safe_number("invalid"), 0)

    def test_normalize_severity(self):
        self.assertEqual(normalize_severity("critical"), "CRITICAL")
        self.assertEqual(normalize_severity("High"), "HIGH")
        self.assertEqual(normalize_severity("Medium"), "MEDIUM")
        self.assertEqual(normalize_severity("Low"), "LOW")

    def test_invalid_severity(self):
        self.assertEqual(normalize_severity("Unknown"), "LOW")
        self.assertEqual(normalize_severity(None), "LOW")

    def test_invalid_violations_input(self):
        with self.assertRaises(ValueError):
            calculate_policy_risk("invalid")

    def test_empty_violations(self):
        result = calculate_policy_risk([])

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "Low")
        self.assertEqual(result["total_violations"], 0)

    def test_single_critical_violation(self):
        result = calculate_policy_risk([
            {"severity": "Critical"}
        ])

        self.assertEqual(result["risk_score"], 40)
        self.assertEqual(result["risk_level"], "Medium")

    def test_single_high_violation(self):
        result = calculate_policy_risk([
            {"severity": "High"}
        ])

        self.assertEqual(result["risk_score"], 25)
        self.assertEqual(result["risk_level"], "Low")

    def test_single_medium_violation(self):
        result = calculate_policy_risk([
            {"severity": "Medium"}
        ])

        self.assertEqual(result["risk_score"], 15)

    def test_single_low_violation(self):
        result = calculate_policy_risk([
            {"severity": "Low"}
        ])

        self.assertEqual(result["risk_score"], 5)

    def test_multiple_violations(self):
        result = calculate_policy_risk(self.violations)

        # 40 + 25 + 15 + repetition penalty 6 = 86
        self.assertEqual(result["risk_score"], 86)
        self.assertEqual(result["risk_level"], "High")

    def test_repetition_penalty(self):
        violations = [
            {"severity": "Low"},
            {"severity": "Low"},
            {"severity": "Low"}
        ]

        result = calculate_policy_risk(violations)

        self.assertEqual(result["repetition_penalty"], 6)
        self.assertEqual(result["risk_score"], 21)

    def test_risk_score_never_exceeds_100(self):
        violations = [
            {"severity": "Critical"}
            for _ in range(20)
        ]

        result = calculate_policy_risk(violations)

        self.assertLessEqual(result["risk_score"], 100)

    def test_invalid_records_are_ignored(self):
        result = calculate_policy_risk([
            {"severity": "High"},
            "invalid",
            None
        ])

        self.assertEqual(result["total_violations"], 1)
        self.assertEqual(result["risk_score"], 25)

    def test_severity_summary(self):
        result = calculate_policy_risk(self.violations)

        summary = result["severity_summary"]

        self.assertEqual(summary["Critical"], 1)
        self.assertEqual(summary["High"], 1)
        self.assertEqual(summary["Medium"], 1)

    def test_critical_risk_factor(self):
        result = calculate_policy_risk([
            {"severity": "Critical"}
        ])

        self.assertTrue(
            any(
                "critical" in factor.lower()
                for factor in result["risk_factors"]
            )
        )

    def test_privacy_safe(self):
        result = calculate_policy_risk(self.violations)

        self.assertTrue(result["privacy_safe"])

    def test_sensitive_values_not_exposed(self):
        result = calculate_policy_risk([
            {
                "severity": "Critical",
                "value": "SECRET_PASSWORD_123"
            }
        ])

        self.assertNotIn(
            "SECRET_PASSWORD_123",
            str(result)
        )

    def test_print_risk_report(self):
        result = calculate_policy_risk(self.violations)
        print_policy_risk_report(result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
