
import unittest

from ai_engine.security_policy_engine import (
    DEFAULT_POLICIES,
    validate_policy_configuration,
    normalize_findings,
    evaluate_security_policies,
    print_policy_report
)


class TestSecurityPolicyEngine(unittest.TestCase):

    def setUp(self):
        self.findings = [
            {"type": "Password", "severity": "Critical"},
            {"type": "CNIC", "severity": "High"},
            {"type": "Credit Card", "severity": "Critical"},
            {"type": "Email", "severity": "Medium"}
        ]

    def test_default_policy_configuration(self):
        self.assertTrue(
            validate_policy_configuration(DEFAULT_POLICIES)
        )

    def test_invalid_policy_configuration(self):
        with self.assertRaises(ValueError):
            validate_policy_configuration("invalid")

    def test_invalid_enabled_value(self):
        with self.assertRaises(ValueError):
            validate_policy_configuration({
                "test_policy": {"enabled": "yes"}
            })

    def test_invalid_finding_limit(self):
        with self.assertRaises(ValueError):
            validate_policy_configuration({
                "maximum_findings": {
                    "enabled": True,
                    "limit": -1
                }
            })

    def test_normalize_findings(self):
        result = normalize_findings(self.findings)
        self.assertEqual(len(result), 4)

    def test_invalid_findings_input(self):
        with self.assertRaises(ValueError):
            normalize_findings("invalid")

    def test_sensitive_values_not_returned(self):
        findings = [
            {
                "type": "Password",
                "severity": "Critical",
                "value": "SECRET_PASSWORD_123"
            }
        ]

        result = evaluate_security_policies(findings)

        self.assertNotIn(
            "SECRET_PASSWORD_123",
            str(result)
        )

    def test_masking_violation(self):
        result = evaluate_security_policies(
            [{"type": "Email", "severity": "Medium"}],
            masking_enabled=False
        )

        self.assertTrue(
            any(
                item["policy"] == "require_sensitive_data_masking"
                for item in result["violations"]
            )
        )

    def test_masking_enabled(self):
        result = evaluate_security_policies(
            [{"type": "Email", "severity": "Medium"}],
            masking_enabled=True
        )

        self.assertFalse(
            any(
                item["policy"] == "require_sensitive_data_masking"
                for item in result["violations"]
            )
        )

    def test_critical_findings_policy(self):
        result = evaluate_security_policies(self.findings)

        self.assertTrue(
            any(
                item["policy"] == "block_critical_findings"
                for item in result["violations"]
            )
        )

    def test_credential_policy(self):
        result = evaluate_security_policies(self.findings)

        self.assertTrue(
            any(
                item["policy"] == "restrict_credentials"
                for item in result["violations"]
            )
        )

    def test_financial_policy(self):
        result = evaluate_security_policies(self.findings)

        self.assertTrue(
            any(
                item["policy"] == "restrict_financial_data"
                for item in result["violations"]
            )
        )

    def test_maximum_findings_policy(self):
        policies = {
            "maximum_findings": {
                "enabled": True,
                "limit": 1
            }
        }

        result = evaluate_security_policies(
            self.findings,
            policies=policies
        )

        self.assertTrue(
            any(
                item["policy"] == "maximum_findings"
                for item in result["violations"]
            )
        )

    def test_empty_findings(self):
        result = evaluate_security_policies([])

        self.assertEqual(result["total_findings"], 0)
        self.assertEqual(result["total_violations"], 0)
        self.assertEqual(result["policy_status"], "PASSED")

    def test_invalid_custom_categories(self):
        policies = {
            "restrict_credentials": {
                "enabled": True,
                "categories": "Password"
            }
        }

        with self.assertRaises(ValueError):
            evaluate_security_policies(
                self.findings,
                policies=policies
            )

    def test_privacy_flag(self):
        result = evaluate_security_policies(self.findings)
        self.assertTrue(result["privacy_safe"])

    def test_policy_status(self):
        result = evaluate_security_policies(self.findings)
        self.assertEqual(
            result["policy_status"],
            "VIOLATIONS FOUND"
        )

    def test_print_policy_report(self):
        result = evaluate_security_policies(self.findings)
        print_policy_report(result)


if __name__ == "__main__":
    unittest.main()
