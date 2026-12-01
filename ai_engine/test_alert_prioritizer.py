
import unittest

from ai_engine.alert_prioritizer import (
    prioritize_alerts,
    print_prioritization_report
)


class TestAlertPrioritizer(unittest.TestCase):

    def setUp(self):
        self.alerts = [
            {
                "alert_type": "Email Exposure",
                "severity": "Medium",
                "document_name": "employee.txt"
            },
            {
                "alert_type": "Password Exposure",
                "severity": "Critical",
                "document_name": "credentials.txt",
                "value": "SecretPassword123"
            },
            {
                "alert_type": "CNIC Exposure",
                "severity": "High",
                "document_name": "records.pdf"
            },
            {
                "alert_type": "Internal Data",
                "severity": "Low",
                "document_name": "general.txt"
            }
        ]

        self.result = prioritize_alerts(self.alerts)

    def test_total_alerts(self):
        self.assertEqual(self.result["total_alerts"], 4)

    def test_critical_alert_priority(self):
        alert = self.result["prioritized_alerts"][0]

        self.assertEqual(alert["severity"], "Critical")
        self.assertEqual(alert["priority"], 1)

    def test_high_alert_priority(self):
        alert = next(
            a for a in self.result["prioritized_alerts"]
            if a["severity"] == "High"
        )

        self.assertEqual(alert["priority"], 2)

    def test_medium_alert_priority(self):
        alert = next(
            a for a in self.result["prioritized_alerts"]
            if a["severity"] == "Medium"
        )

        self.assertEqual(alert["priority"], 3)

    def test_low_alert_priority(self):
        alert = next(
            a for a in self.result["prioritized_alerts"]
            if a["severity"] == "Low"
        )

        self.assertEqual(alert["priority"], 4)

    def test_alerts_are_sorted(self):
        priorities = [
            a["priority"]
            for a in self.result["prioritized_alerts"]
        ]

        self.assertEqual(priorities, sorted(priorities))

    def test_investigation_ranking(self):
        ranks = [
            a["investigation_rank"]
            for a in self.result["prioritized_alerts"]
        ]

        self.assertEqual(ranks, [1, 2, 3, 4])

    def test_priority_summary(self):
        summary = self.result["priority_summary"]

        self.assertEqual(summary["immediate"], 1)
        self.assertEqual(summary["urgent"], 1)
        self.assertEqual(summary["normal"], 1)
        self.assertEqual(summary["low"], 1)

    def test_invalid_input(self):
        with self.assertRaises(TypeError):
            prioritize_alerts("invalid")

    def test_empty_alert_list(self):
        result = prioritize_alerts([])

        self.assertEqual(result["total_alerts"], 0)
        self.assertEqual(result["prioritized_alerts"], [])

    def test_sensitive_values_not_exposed(self):
        result_text = str(self.result)

        self.assertNotIn("SecretPassword123", result_text)

    def test_privacy_flag(self):
        self.assertTrue(self.result["privacy_safe"])

    def test_unknown_severity(self):
        result = prioritize_alerts([
            {
                "alert_type": "Unknown Alert",
                "severity": "Extreme"
            }
        ])

        alert = result["prioritized_alerts"][0]

        self.assertEqual(alert["priority"], 5)
        self.assertEqual(alert["priority_label"], "Unclassified")

    def test_print_report(self):
        print_prioritization_report(self.result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
