
import json
import tempfile
import unittest
from pathlib import Path

from ai_engine.policy_history import (
    validate_policy_record,
    save_policy_history,
    load_policy_history,
    compare_policy_history,
    print_policy_history
)


class TestPolicyHistory(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.history_dir = Path(self.temp_dir.name)

        self.analytics = {
            "overview": {
                "total_findings": 5,
                "total_violations": 3,
                "policies_triggered": 2,
                "policy_status": "VIOLATIONS FOUND",
                "highest_severity": "Critical"
            }
        }

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_validate_policy_record(self):
        record = validate_policy_record(self.analytics)

        self.assertEqual(record["total_findings"], 5)
        self.assertEqual(record["total_violations"], 3)
        self.assertTrue(record["privacy_safe"])

    def test_invalid_record(self):
        with self.assertRaises(ValueError):
            validate_policy_record("invalid")

    def test_missing_overview(self):
        with self.assertRaises(ValueError):
            validate_policy_record({})

    def test_save_policy_history(self):
        result = save_policy_history(
            self.analytics,
            self.history_dir
        )

        self.assertTrue(result["success"])
        self.assertTrue(Path(result["file_path"]).exists())

    def test_load_policy_history(self):
        save_policy_history(self.analytics, self.history_dir)

        records = load_policy_history(self.history_dir)

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["total_violations"], 3)

    def test_save_multiple_records(self):
        save_policy_history(self.analytics, self.history_dir)
        save_policy_history(self.analytics, self.history_dir)

        records = load_policy_history(self.history_dir)

        self.assertEqual(len(records), 2)

    def test_empty_history(self):
        records = load_policy_history(self.history_dir)

        self.assertEqual(records, [])

    def test_invalid_history_directory(self):
        file_path = self.history_dir / "not_a_directory"
        file_path.write_text("test", encoding="utf-8")

        with self.assertRaises(ValueError):
            load_policy_history(file_path)

    def test_corrupted_json_is_skipped(self):
        bad_file = self.history_dir / "policy_corrupted.json"
        bad_file.write_text("{invalid json", encoding="utf-8")

        records = load_policy_history(self.history_dir)

        self.assertEqual(records, [])

    def test_sensitive_values_not_saved(self):
        analytics = {
            "overview": self.analytics["overview"],
            "sensitive_value": "SECRET_PASSWORD_123"
        }

        save_policy_history(analytics, self.history_dir)

        records = load_policy_history(self.history_dir)

        self.assertNotIn(
            "SECRET_PASSWORD_123",
            str(records)
        )

    def test_compare_increased_violations(self):
        records = [
            {"total_violations": 2},
            {"total_violations": 5}
        ]

        result = compare_policy_history(records)

        self.assertEqual(result["trend"], "INCREASED")
        self.assertEqual(result["change"], 3)

    def test_compare_decreased_violations(self):
        records = [
            {"total_violations": 5},
            {"total_violations": 2}
        ]

        result = compare_policy_history(records)

        self.assertEqual(result["trend"], "DECREASED")
        self.assertEqual(result["change"], -3)

    def test_compare_unchanged_violations(self):
        records = [
            {"total_violations": 3},
            {"total_violations": 3}
        ]

        result = compare_policy_history(records)

        self.assertEqual(result["trend"], "UNCHANGED")
        self.assertEqual(result["change"], 0)

    def test_insufficient_history(self):
        result = compare_policy_history([
            {"total_violations": 2}
        ])

        self.assertFalse(result["comparison_available"])

    def test_invalid_comparison_input(self):
        with self.assertRaises(ValueError):
            compare_policy_history("invalid")

    def test_privacy_safe_loaded_records(self):
        save_policy_history(self.analytics, self.history_dir)

        records = load_policy_history(self.history_dir)

        self.assertTrue(records[0]["privacy_safe"])

    def test_print_policy_history(self):
        save_policy_history(self.analytics, self.history_dir)

        records = load_policy_history(self.history_dir)

        print_policy_history(records)


if __name__ == "__main__":
    unittest.main()
