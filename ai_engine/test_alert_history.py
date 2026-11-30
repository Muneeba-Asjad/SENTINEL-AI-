
"""Automated tests for SENTINEL AI alert history."""

import json
import tempfile
import unittest
from pathlib import Path

from ai_engine.alert_history import (
    save_alert_history,
    load_alert_history,
    filter_alerts,
    validate_alert,
)


class TestAlertHistory(unittest.TestCase):

    def setUp(self):
        self.sample_alert = {
            "alert_id": "alert001",
            "alert_type": "Sensitive Data Detection",
            "severity": "Critical",
            "priority": 1,
            "document_name": "employee_records.txt",
            "description": "Critical sensitive data detected.",
            "recommendation": "Mask sensitive information.",
            "action_required": "Immediate investigation required.",
            "created_at": "2026-11-30T10:00:00+00:00",
            "value": "35202-1234567-1"
        }

        self.sample_result = {
            "alerts": [
                self.sample_alert,
                {
                    "alert_id": "alert002",
                    "alert_type": "Document Risk",
                    "severity": "High",
                    "priority": 2,
                    "document_name": "customer_data.pdf",
                    "description": "High document risk detected.",
                    "recommendation": "Review document access.",
                    "action_required": "Prompt security review required."
                }
            ]
        }

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

    def test_alert_saved_successfully(self):
        result = save_alert_history(
            self.sample_result,
            self.temp_dir.name
        )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["total_alerts"], 2)
        self.assertTrue(Path(result["history_path"]).is_file())

    def test_saved_history_can_be_loaded(self):
        result = save_alert_history(
            self.sample_result,
            self.temp_dir.name
        )

        history = load_alert_history(result["history_path"])

        self.assertEqual(history["total_alerts"], 2)
        self.assertEqual(len(history["alerts"]), 2)

    def test_sensitive_value_not_saved(self):
        result = save_alert_history(
            self.sample_result,
            self.temp_dir.name
        )

        with open(
            result["history_path"],
            "r",
            encoding="utf-8"
        ) as file:
            content = file.read()

        self.assertNotIn("35202-1234567-1", content)
        self.assertNotIn('"value"', content)

    def test_severity_filter(self):
        result = save_alert_history(
            self.sample_result,
            self.temp_dir.name
        )

        history = load_alert_history(result["history_path"])
        filtered = filter_alerts(
            history["alerts"],
            severity="Critical"
        )

        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["severity"], "Critical")

    def test_document_filter(self):
        result = save_alert_history(
            self.sample_result,
            self.temp_dir.name
        )

        history = load_alert_history(result["history_path"])
        filtered = filter_alerts(
            history["alerts"],
            document_name="customer_data.pdf"
        )

        self.assertEqual(len(filtered), 1)
        self.assertEqual(
            filtered[0]["document_name"],
            "customer_data.pdf"
        )

    def test_invalid_severity_rejected(self):
        with self.assertRaises(ValueError):
            validate_alert({
                "severity": "Unknown"
            })

    def test_invalid_alert_type_rejected(self):
        with self.assertRaises(TypeError):
            validate_alert("invalid")

    def test_invalid_filter_rejected(self):
        with self.assertRaises(ValueError):
            filter_alerts(
                self.sample_result["alerts"],
                severity="Unknown"
            )

    def test_missing_history_file_rejected(self):
        missing_path = Path(self.temp_dir.name) / "missing.json"

        with self.assertRaises(FileNotFoundError):
            load_alert_history(missing_path)

    def test_invalid_history_format_rejected(self):
        invalid_path = Path(self.temp_dir.name) / "invalid.json"
        invalid_path.write_text(
            json.dumps({"history_id": "test"}),
            encoding="utf-8"
        )

        with self.assertRaises(ValueError):
            load_alert_history(invalid_path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
