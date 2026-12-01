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
        result = validate_alert("invalid")

        self.assertFalse(result)

    def test_save_alert_history(self):
        result = save_alert_history(
            self.alerts,
            history_directory=self.history_dir
        )

        self.assertTrue(result)

    def test_load_saved_alert_history(self):
        saved = save_alert_history(
            self.alerts,
            history_directory=self.history_dir
        )

        self.assertTrue(saved)

        files = list(self.history_dir.glob(
            "SENTINEL_ALERT_HISTORY_*.json"
        ))

        self.assertTrue(files)

        loaded = load_alert_history(files[0])

        self.assertIsInstance(loaded, (list, dict))

    def test_filter_critical_alerts(self):
        result = filter_alerts(
            self.alerts,
            severity="Critical"
        )

        self.assertTrue(
            all(item.get("severity") == "Critical" for item in result)
        )

    def test_filter_high_alerts(self):
        result = filter_alerts(
            self.alerts,
            severity="High"
        )

        self.assertTrue(
            all(item.get("severity") == "High" for item in result)
        )

    def test_search_by_document_name(self):
        save_alert_history(
            self.alerts,
            history_directory=self.history_dir
        )

        result = search_alert_history(
            document_name="employee_records",
            history_directory=self.history_dir
        )

        self.assertTrue(result)
        self.assertTrue(
            any(
                "employee_records" in item.get("document_name", "")
                for item in result
            )
        )

    def test_search_by_severity(self):
        save_alert_history(
            self.alerts,
            history_directory=self.history_dir
        )

        result = search_alert_history(
            severity="Critical",
            history_directory=self.history_dir
        )

        self.assertTrue(result)
        self.assertTrue(
            all(item.get("severity") == "Critical" for item in result)
        )

    def test_search_by_keyword(self):
        save_alert_history(
            self.alerts,
            history_directory=self.history_dir
        )

        result = search_alert_history(
            search_text="Password",
            history_directory=self.history_dir
        )

        self.assertTrue(result)

    def test_search_does_not_expose_sensitive_values(self):
        save_alert_history(
            self.alerts,
            history_directory=self.history_dir
        )

        result = search_alert_history(
            search_text="Critical",
            history_directory=self.history_dir
        )

        serialized = json.dumps(result)

        self.assertNotIn("12345-1234567-1", serialized)
        self.assertNotIn("SecretPassword123", serialized)


if __name__ == "__main__":
    unittest.main(verbosity=2)