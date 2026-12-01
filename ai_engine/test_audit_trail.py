
import json
import tempfile
import unittest
from pathlib import Path

from ai_engine.audit_trail import (
    create_audit_event,
    validate_audit_event,
    record_audit_event,
    load_audit_events,
    filter_audit_events,
    build_audit_summary,
    print_audit_report
)


class TestAuditTrail(unittest.TestCase):

    def setUp(self):
        self.event = create_audit_event(
            "DOCUMENT_ANALYSIS_STARTED",
            "Document analysis started.",
            severity="INFO",
            actor="AI_ENGINE",
            document_name="employee.pdf"
        )

    def test_create_audit_event(self):
        self.assertEqual(
            self.event["event_type"],
            "DOCUMENT_ANALYSIS_STARTED"
        )

    def test_event_has_unique_id(self):
        second = create_audit_event(
            "INCIDENT_CREATED",
            "New incident created."
        )
        self.assertNotEqual(
            self.event["event_id"],
            second["event_id"]
        )

    def test_valid_audit_event(self):
        self.assertTrue(validate_audit_event(self.event))

    def test_invalid_event_type(self):
        with self.assertRaises(ValueError):
            create_audit_event(
                "UNKNOWN_EVENT",
                "Invalid event."
            )

    def test_invalid_severity(self):
        with self.assertRaises(ValueError):
            create_audit_event(
                "INCIDENT_CREATED",
                "Incident created.",
                severity="UNKNOWN"
            )

    def test_empty_description(self):
        with self.assertRaises(ValueError):
            create_audit_event(
                "INCIDENT_CREATED",
                ""
            )

    def test_invalid_event_validation(self):
        with self.assertRaises(ValueError):
            validate_audit_event("invalid")

    def test_record_audit_event(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            result = record_audit_event(
                "INCIDENT_CREATED",
                "Security incident created.",
                audit_directory=temp_dir
            )

            self.assertTrue(result["success"])
            self.assertTrue(Path(result["file_path"]).exists())

    def test_load_audit_events(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            record_audit_event(
                "INCIDENT_CREATED",
                "Incident created.",
                audit_directory=temp_dir
            )

            events = load_audit_events(temp_dir)

            self.assertEqual(len(events), 1)

    def test_filter_by_severity(self):
        events = [
            self.event,
            create_audit_event(
                "SENSITIVE_DATA_DETECTED",
                "Sensitive data detected.",
                severity="HIGH"
            )
        ]

        result = filter_audit_events(
            events,
            severity="HIGH"
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["severity"], "HIGH")

    def test_filter_by_event_type(self):
        result = filter_audit_events(
            [self.event],
            event_type="DOCUMENT_ANALYSIS_STARTED"
        )

        self.assertEqual(len(result), 1)

    def test_audit_summary(self):
        events = [
            self.event,
            create_audit_event(
                "INCIDENT_CREATED",
                "Incident created.",
                severity="HIGH"
            )
        ]

        summary = build_audit_summary(events)

        self.assertEqual(summary["total_events"], 2)
        self.assertEqual(
            summary["events_by_severity"]["HIGH"],
            1
        )

    def test_empty_audit_summary(self):
        summary = build_audit_summary([])

        self.assertEqual(summary["total_events"], 0)

    def test_invalid_summary_input(self):
        with self.assertRaises(ValueError):
            build_audit_summary("invalid")

    def test_sensitive_values_not_saved(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            event = create_audit_event(
                "INCIDENT_CREATED",
                "Incident created."
            )

            event["password"] = "SECRET_PASSWORD_123"

            file_path = Path(temp_dir) / "test.json"

            with file_path.open("w", encoding="utf-8") as file:
                json.dump(event, file)

            loaded = load_audit_events(temp_dir)

            self.assertNotIn(
                "SECRET_PASSWORD_123",
                str(loaded)
            )

    def test_privacy_flag(self):
        self.assertTrue(self.event["privacy_safe"])

    def test_print_audit_report(self):
        print_audit_report([self.event])


if __name__ == "__main__":
    unittest.main()
    