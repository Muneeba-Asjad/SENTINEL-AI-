
import json
import tempfile
import unittest
from pathlib import Path

from ai_engine.incident_lifecycle import (
    create_incident,
    validate_incident,
    update_incident_status,
    get_incident_summary,
    save_incident_history,
    print_incident_lifecycle
)


class TestIncidentLifecycle(unittest.TestCase):

    def setUp(self):
        self.incident = create_incident(
            "INC-001",
            "employee_records.pdf",
            "Critical"
        )

    def test_create_incident(self):
        self.assertEqual(self.incident["status"], "Open")

    def test_initial_status_history(self):
        self.assertEqual(
            self.incident["status_history"][0]["status"],
            "Open"
        )

    def test_valid_incident(self):
        self.assertTrue(validate_incident(self.incident))

    def test_invalid_incident(self):
        with self.assertRaises(ValueError):
            validate_incident("invalid")

    def test_update_to_investigating(self):
        updated = update_incident_status(
            self.incident,
            "Investigating",
            "Investigation started."
        )
        self.assertEqual(updated["status"], "Investigating")

    def test_complete_lifecycle(self):
        incident = update_incident_status(
            self.incident, "Investigating"
        )
        incident = update_incident_status(
            incident, "Contained"
        )
        incident = update_incident_status(
            incident, "Resolved"
        )

        self.assertEqual(incident["status"], "Resolved")
        self.assertEqual(len(incident["status_history"]), 4)

    def test_invalid_transition(self):
        with self.assertRaises(ValueError):
            update_incident_status(
                self.incident,
                "Resolved"
            )

    def test_duplicate_status(self):
        with self.assertRaises(ValueError):
            update_incident_status(
                self.incident,
                "Open"
            )

    def test_unknown_status(self):
        with self.assertRaises(ValueError):
            update_incident_status(
                self.incident,
                "Unknown"
            )

    def test_original_incident_unchanged(self):
        original_status = self.incident["status"]

        update_incident_status(
            self.incident,
            "Investigating"
        )

        self.assertEqual(
            self.incident["status"],
            original_status
        )

    def test_incident_summary(self):
        second = create_incident(
            "INC-002",
            "finance.pdf",
            "High"
        )

        summary = get_incident_summary([
            self.incident,
            second
        ])

        self.assertEqual(summary["total_incidents"], 2)
        self.assertEqual(summary["Open"], 2)

    def test_invalid_summary_input(self):
        with self.assertRaises(ValueError):
            get_incident_summary("invalid")

    def test_save_incident_history(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            saved_path = save_incident_history(
                [self.incident],
                temp_dir
            )

            self.assertTrue(Path(saved_path).exists())

            with open(saved_path, encoding="utf-8") as file:
                data = json.load(file)

            self.assertEqual(data["total_incidents"], 1)
            self.assertTrue(data["privacy_safe"])

    def test_saved_history_excludes_sensitive_values(self):
        incident = dict(self.incident)
        incident["value"] = "SECRET_PASSWORD_123"

        with tempfile.TemporaryDirectory() as temp_dir:
            saved_path = save_incident_history(
                [incident],
                temp_dir
            )

            content = Path(saved_path).read_text(
                encoding="utf-8"
            )

            self.assertNotIn(
                "SECRET_PASSWORD_123",
                content
            )

    def test_invalid_save_input(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            with self.assertRaises(ValueError):
                save_incident_history(
                    "invalid",
                    temp_dir
                )

    def test_print_lifecycle(self):
        print_incident_lifecycle([self.incident])


if __name__ == "__main__":
    unittest.main()
