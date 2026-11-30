
"""Automated tests for SENTINEL AI security alerts."""

import unittest

from ai_engine.security_alerts import (
    generate_security_alerts,
    normalize_score,
    get_risk_level,
)


class TestSecurityAlerts(unittest.TestCase):

    def setUp(self):
        self.analysis = {
            "document_name": "employee_records.txt",
            "risk_score": 95,
            "findings": [
                {"type": "CNIC", "severity": "Critical"},
                {"type": "Password", "severity": "Critical"},
                {"type": "Email", "severity": "Medium"}
            ]
        }

    def test_critical_document_alert(self):
        result = generate_security_alerts(self.analysis)

        self.assertEqual(result["document_risk_level"], "Critical")
        self.assertGreaterEqual(result["critical_alerts"], 1)

    def test_high_risk_document_alert(self):
        data = {
            "risk_score": 75,
            "findings": []
        }

        result = generate_security_alerts(data)

        self.assertEqual(result["document_risk_level"], "High")
        self.assertEqual(result["total_alerts"], 1)

    def test_low_risk_has_no_document_alert(self):
        data = {
            "risk_score": 20,
            "findings": []
        }

        result = generate_security_alerts(data)

        self.assertEqual(result["document_risk_level"], "Low")
        self.assertEqual(result["total_alerts"], 0)

    def test_sensitive_finding_alerts(self):
        result = generate_security_alerts(self.analysis)

        alert_types = [
            alert["description"] for alert in result["alerts"]
        ]

        self.assertTrue(
            any("CNIC" in description for description in alert_types)
        )
        self.assertTrue(
            any("Password" in description for description in alert_types)
        )

    def test_duplicate_alerts_removed(self):
        data = {
            "risk_score": 20,
            "findings": [
                {"type": "Password", "severity": "Critical"},
                {"type": "Password", "severity": "Critical"}
            ]
        }

        result = generate_security_alerts(data)

        self.assertEqual(result["total_alerts"], 1)

    def test_sensitive_values_not_exposed(self):
        secret = "MySecretPassword123!"
        data = {
            "risk_score": 95,
            "findings": [
                {
                    "type": "Password",
                    "severity": "Critical",
                    "value": secret
                }
            ]
        }

        result = generate_security_alerts(data)

        self.assertNotIn(secret, str(result))

    def test_alert_priority_order(self):
        result = generate_security_alerts(self.analysis)
        priorities = [
            alert["priority"] for alert in result["alerts"]
        ]

        self.assertEqual(priorities, sorted(priorities))

    def test_invalid_analysis_type(self):
        with self.assertRaises(TypeError):
            generate_security_alerts("invalid")

    def test_invalid_findings_type(self):
        with self.assertRaises(TypeError):
            generate_security_alerts({
                "risk_score": 50,
                "findings": "invalid"
            })

    def test_score_validation(self):
        self.assertEqual(normalize_score(120), 100)
        self.assertEqual(normalize_score(-5), 0)
        self.assertEqual(normalize_score("invalid"), 0)
        self.assertEqual(get_risk_level(95), "Critical")
        self.assertEqual(get_risk_level(75), "High")


if __name__ == "__main__":
    unittest.main(verbosity=2)
