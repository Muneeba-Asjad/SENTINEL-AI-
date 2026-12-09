
import unittest

from ai_engine.incident_correlation import (
    correlate_security_incidents,
    print_incident_report
)


class TestIncidentCorrelation(unittest.TestCase):

    def setUp(self):
        self.alerts = [
            {
                "alert_type": "Password Exposure",
                "severity": "Critical",
                "document_name": "employee_records.pdf",
                "value": "Secret123"
            },
            {
                "alert_type": "CNIC Exposure",
                "severity": "High",
                "document_name": "employee_records.pdf"
            },
            {
                "alert_type": "Email Exposure",
                "severity": "Medium",
                "document_name": "employee_records.pdf"
            },
            {
                "alert_type": "Internal Data",
                "severity": "Low",
                "document_name": "general.txt"
            }
        ]

        self.result = correlate_security_incidents(self.alerts)

    def test_total_alerts_analyzed(self):
        self.assertEqual(
            self.result["total_alerts_analyzed"], 4
        )

    def test_incident_count(self):
        self.assertEqual(
            self.result["total_incidents"], 1
        )

    def test_critical_incident_level(self):
        incident = self.result["incidents"][0]
        self.assertEqual(incident["incident_level"], "Critical")

    def test_related_alert_count(self):
        incident = self.result["incidents"][0]
        self.assertEqual(incident["total_related_alerts"], 3)

    def test_document_grouping(self):
        incident = self.result["incidents"][0]
        self.assertEqual(
            incident["document_name"],
            "employee_records.pdf"
        )

    def test_alert_types(self):
        incident = self.result["incidents"][0]

        self.assertIn("Password Exposure", incident["alert_types"])
        self.assertIn("CNIC Exposure", incident["alert_types"])
        self.assertIn("Email Exposure", incident["alert_types"])

    def test_single_alert_no_incident(self):
        result = correlate_security_incidents([
            {
                "alert_type": "Email Exposure",
                "severity": "Medium",
                "document_name": "single.txt"
            }
        ])

        self.assertEqual(result["total_incidents"], 0)

    def test_empty_alerts(self):
        result = correlate_security_incidents([])

        self.assertEqual(result["total_alerts_analyzed"], 0)
        self.assertEqual(result["total_incidents"], 0)

    def test_invalid_input(self):
        with self.assertRaises(TypeError):
            correlate_security_incidents("invalid")

    def test_multiple_document_incidents(self):
        alerts = [
            {
                "alert_type": "Password Exposure",
                "severity": "Critical",
                "document_name": "file1.txt"
            },
            {
                "alert_type": "CNIC Exposure",
                "severity": "High",
                "document_name": "file1.txt"
            },
            {
                "alert_type": "Email Exposure",
                "severity": "Medium",
                "document_name": "file2.txt"
            },
            {
                "alert_type": "Phone Exposure",
                "severity": "Low",
                "document_name": "file2.txt"
            }
        ]

        result = correlate_security_incidents(alerts)

        self.assertEqual(result["total_incidents"], 2)

    def test_sensitive_values_not_exposed(self):
        result_text = str(self.result)

        self.assertNotIn("Secret123", result_text)

    def test_privacy_flag(self):
        self.assertTrue(self.result["privacy_safe"])

    def test_print_report(self):
        print_incident_report(self.result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
