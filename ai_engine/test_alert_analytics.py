
import unittest

from ai_engine.alert_analytics import (
    build_alert_analytics,
    print_alert_analytics,
)


class TestAlertAnalytics(unittest.TestCase):

    def setUp(self):
        self.alerts = [
            {
                "alert_type": "Password Exposure",
                "severity": "Critical",
                "document_name": "employee.txt",
                "value": "SecretPassword123"
            },
            {
                "alert_type": "CNIC Exposure",
                "severity": "High",
                "document_name": "employee.txt",
                "value": "12345-1234567-1"
            },
            {
                "alert_type": "Password Exposure",
                "severity": "Critical",
                "document_name": "credentials.txt"
            },
            {
                "alert_type": "Email Exposure",
                "severity": "Medium",
                "document_name": "general.txt"
            }
        ]

        self.analytics = build_alert_analytics(self.alerts)

    def test_total_alert_count(self):
        self.assertEqual(
            self.analytics["overview"]["total_alerts"], 4
        )

    def test_critical_alert_count(self):
        self.assertEqual(
            self.analytics["overview"]["critical"], 2
        )

    def test_high_alert_count(self):
        self.assertEqual(
            self.analytics["overview"]["high"], 1
        )

    def test_medium_alert_count(self):
        self.assertEqual(
            self.analytics["overview"]["medium"], 1
        )

    def test_low_alert_count(self):
        self.assertEqual(
            self.analytics["overview"]["low"], 0
        )

    def test_security_status(self):
        self.assertEqual(
            self.analytics["overview"]["security_status"],
            "CRITICAL"
        )

    def test_most_common_alert(self):
        self.assertEqual(
            self.analytics["most_common_alert_type"],
            "Password Exposure"
        )

    def test_document_alert_count(self):
        documents = self.analytics["document_summary"]

        employee = next(
            item for item in documents
            if item["document_name"] == "employee.txt"
        )

        self.assertEqual(employee["alert_count"], 2)

    def test_invalid_input(self):
        with self.assertRaises(TypeError):
            build_alert_analytics("invalid")

    def test_empty_alert_list(self):
        result = build_alert_analytics([])

        self.assertEqual(
            result["overview"]["total_alerts"], 0
        )

        self.assertEqual(
            result["overview"]["security_status"], "LOW"
        )

    def test_sensitive_values_not_exposed(self):
        result = build_alert_analytics(self.alerts)

        result_text = str(result)

        self.assertNotIn("SecretPassword123", result_text)
        self.assertNotIn("12345-1234567-1", result_text)

    def test_privacy_flag(self):
        self.assertTrue(self.analytics["privacy_safe"])

    def test_print_analytics(self):
        print_alert_analytics(self.analytics)


if __name__ == "__main__":
    unittest.main(verbosity=2)
