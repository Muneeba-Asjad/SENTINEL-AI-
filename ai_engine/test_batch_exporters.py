
"""Automated tests for SENTINEL AI batch report exporters."""

import csv
import tempfile
import unittest
from pathlib import Path

from ai_engine.batch_csv_exporter import (
    prepare_csv_rows,
    export_batch_csv,
)


class TestBatchCSVExporter(unittest.TestCase):

    def setUp(self):
        self.batch_result = {
            "status": "completed",
            "results": [
                {
                    "file_name": "employee_records.txt",
                    "status": "completed",
                    "risk_score": 92.5,
                    "risk_level": "Critical",
                    "investigation_priority": 1,
                    "reports": {
                        "json": "report.json",
                        "pdf": "report.pdf"
                    },
                    "analysis": {
                        "findings": [
                            {
                                "type": "CNIC",
                                "value": "35202-1234567-1"
                            },
                            {
                                "type": "Password",
                                "value": "SecretPassword123!"
                            }
                        ]
                    }
                },
                {
                    "file_name": "failed_document.pdf",
                    "status": "failed",
                    "error_type": "FileNotFoundError",
                    "reports": {}
                }
            ]
        }

    def test_csv_rows_created(self):
        rows = prepare_csv_rows(self.batch_result)

        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["total_findings"], 2)
        self.assertEqual(rows[0]["risk_level"], "Critical")

    def test_failed_document_is_included(self):
        rows = prepare_csv_rows(self.batch_result)

        failed = rows[1]
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["error_type"], "FileNotFoundError")

    def test_sensitive_values_not_exported(self):
        rows = prepare_csv_rows(self.batch_result)
        exported_text = str(rows)

        self.assertNotIn("35202-1234567-1", exported_text)
        self.assertNotIn("SecretPassword123!", exported_text)

    def test_invalid_batch_result_rejected(self):
        with self.assertRaises(ValueError):
            prepare_csv_rows({"status": "failed", "results": []})

    def test_invalid_input_type_rejected(self):
        with self.assertRaises(TypeError):
            prepare_csv_rows("invalid")

    def test_csv_file_generated(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            result = export_batch_csv(
                self.batch_result,
                output_directory=temp_dir
            )

            self.assertEqual(result["status"], "success")
            self.assertTrue(Path(result["report_path"]).is_file())
            self.assertEqual(result["total_documents"], 2)
            self.assertEqual(result["successful_documents"], 1)
            self.assertEqual(result["failed_documents"], 1)

    def test_csv_content_is_privacy_safe(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            result = export_batch_csv(
                self.batch_result,
                output_directory=temp_dir
            )

            with open(
                result["report_path"],
                "r",
                encoding="utf-8-sig",
                newline=""
            ) as file:
                content = file.read()

            self.assertIn("employee_records.txt", content)
            self.assertNotIn("35202-1234567-1", content)
            self.assertNotIn("SecretPassword123!", content)


if __name__ == "__main__":
    unittest.main(verbosity=2)
