
"""Automated tests for SENTINEL AI batch analytics."""

import unittest

from ai_engine.batch_analytics import (
    build_batch_analytics,
    normalize_level,
    safe_number,
)


class TestBatchAnalytics(unittest.TestCase):

    def setUp(self):
        self.sample = {
            "status": "completed",
            "results": [
                {
                    "file_name": "employee.txt",
                    "status": "completed",
                    "risk_score": 95,
                    "risk_level": "Critical",
                    "analysis": {
                        "findings": [
                            {"type": "CNIC"},
                            {"type": "Password"}
                        ]
                    }
                },
                {
                    "file_name": "public.txt",
                    "status": "completed",
                    "risk_score": 20,
                    "risk_level": "Low",
                    "analysis": {"findings": []}
                },
                {
                    "file_name": "failed.pdf",
                    "status": "failed"
                }
            ]
        }

    def test_document_totals(self):
        result = build_batch_analytics(self.sample)
        overview = result["overview"]

        self.assertEqual(overview["total_documents"], 3)
        self.assertEqual(overview["successful_documents"], 2)
        self.assertEqual(overview["failed_documents"], 1)

    def test_average_risk(self):
        result = build_batch_analytics(self.sample)

        self.assertEqual(
            result["overview"]["average_risk_score"],
            57.5
        )

    def test_risk_distribution(self):
        result = build_batch_analytics(self.sample)

        self.assertEqual(
            result["risk_distribution"]["Critical"], 1
        )
        self.assertEqual(
            result["risk_distribution"]["Low"], 1
        )

    def test_total_findings(self):
        result = build_batch_analytics(self.sample)

        self.assertEqual(
            result["overview"]["total_findings"], 2
        )

    def test_highest_risk_document(self):
        result = build_batch_analytics(self.sample)
        highest = result["highest_risk_document"]

        self.assertEqual(highest["document_name"], "employee.txt")
        self.assertEqual(highest["risk_score"], 95)

    def test_empty_batch(self):
        result = build_batch_analytics({
            "status": "completed",
            "results": []
        })

        self.assertEqual(result["overview"]["total_documents"], 0)
        self.assertEqual(result["overview"]["average_risk_score"], 0)
        self.assertIsNone(result["highest_risk_document"])

    def test_invalid_batch_type(self):
        with self.assertRaises(TypeError):
            build_batch_analytics("invalid")

    def test_incomplete_batch_rejected(self):
        with self.assertRaises(ValueError):
            build_batch_analytics({
                "status": "failed",
                "results": []
            })

    def test_safe_number(self):
        self.assertEqual(safe_number(75), 75.0)
        self.assertEqual(safe_number("75"), 0)
        self.assertEqual(safe_number(float("nan")), 0)
        self.assertEqual(safe_number(float("inf")), 0)

    def test_risk_level_normalization(self):
        self.assertEqual(normalize_level("Critical", 20), "Critical")
        self.assertEqual(normalize_level("Unknown", 95), "Critical")
        self.assertEqual(normalize_level(None, 20), "Low")


if __name__ == "__main__":
    unittest.main(verbosity=2)
