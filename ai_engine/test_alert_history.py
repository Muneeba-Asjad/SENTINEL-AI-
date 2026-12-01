
import json
import tempfile
import unittest
from pathlib import Path

from ai_engine.alert_history import (
    validate_alert,
    save_alert_history,
    load_alert_history,
    filter_alerts,
    search_alert_history,
)


class TestAlertHistory(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.history_dir = Path(self.temp_dir.name)

        self.alerts = [
            {
                "alert_id": "alert-001",
                "alert_type": "Critical Document Risk",
                "severity": "Critical",
                "document_name": "employee_records.pdf",
                "description": "Sensitive employee information detected",
                "recommendation": "Restrict document access",
                "value": "12345-1234567-1",
            },
            {
                "alert_id": "alert-002",
                "alert_type": "High Password Risk",
                "severity": "High",
                "document_name": "credentials.txt",
                "description": "Password exposure detected",
                "recommendation": "Change exposed password",
                "value": "SecretPassword123",
            },
            {
                "alert_id": "alert-003",
                "alert_type": "Medium Data Risk",
                "severity": "Medium",
                "document_name": "general.txt",
                "description": "Internal information detected",
                "recommendation": "Review document permissions",
            },
        ]

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_validate_alert_removes_sensitive_value(self):
        result = validate_alert(self.alerts[0])
        self.assertIsInstance(result, dict)
        self.assertNotIn("value", result)

    def test_invalid_alert_rejected(self):
        self.assertEqual(validate_alert("invalid"), {})

    def test_save_alert_history(self):
        result = save_alert_history(
            self.alerts,
            history_directory=self.history_dir
        )
        self.assertTrue(result)

    def test_load_saved_alert_history(self):
        save_alert_history(
            self.alerts,
            history_directory=self.history_dir
        )

        files = list(
            self.history_dir.glob("SENTINEL_ALERT_HISTORY_*.json")
        )

        self.assertTrue(files)

        loaded = load_alert_history(files[0])
        self.assertEqual(len(loaded), 3)

    def test_filter_critical_alerts(self):
        result = filter_alerts(self.alerts, severity="Critical")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["severity"], "Critical")

    def test_filter_high_alerts(self):
        result = filter_alerts(self.alerts, severity="High")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["severity"], "High")

    def test_search_by_document_name(self):
        save_alert_history(
            self.alerts,
            history_directory=self.history_dir
        )

        result = search_alert_history(
            document_name="employee_records",
            history_directory=self.history_dir
        )

        self.assertEqual(len(result), 1)

    def test_search_by_severity(self):
        save_alert_history(
            self.alerts,
            history_directory=self.history_dir
        )

        result = search_alert_history(
            severity="Critical",
            history_directory=self.history_dir
        )

        self.assertEqual(len(result), 1)

    def test_search_by_keyword(self):
        save_alert_history(
            self.alerts,
            history_directory=self.history_dir
        )

        result = search_alert_history(
            search_text="Password",
            history_directory=self.history_dir
        )

        self.assertEqual(len(result), 1)

    def test_sensitive_values_not_exposed(self):
        save_alert_history(
            self.alerts,
            history_directory=self.history_dir
        )

        files = list(
            self.history_dir.glob("SENTINEL_ALERT_HISTORY_*.json")
        )

        content = files[0].read_text(encoding="utf-8")

        self.assertNotIn("12345-1234567-1", content)
        self.assertNotIn("SecretPassword123", content)


if __name__ == "__main__":
    unittest.main(verbosity=2)
