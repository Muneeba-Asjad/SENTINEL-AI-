
"""Automated tests for SENTINEL AI risk trend analyzer."""

import unittest

from ai_engine.risk_trend_analyzer import (
    compare_batch_snapshots,
    safe_count,
    safe_score,
)


class TestRiskTrendAnalyzer(unittest.TestCase):

    def setUp(self):
        self.previous = {
            "overview": {
                "total_documents": 10,
                "average_risk_score": 45,
                "total_findings": 20
            },
            "risk_distribution": {
                "Critical": 2,
                "High": 3,
                "Medium": 3,
                "Low": 2
            }
        }

        self.current = {
            "overview": {
                "total_documents": 12,
                "average_risk_score": 62.5,
                "total_findings": 29
            },
            "risk_distribution": {
                "Critical": 4,
                "High": 3,
                "Medium": 3,
                "Low": 2
            }
        }

    def test_increasing_risk(self):
        result = compare_batch_snapshots(
            self.previous, self.current
        )

        self.assertEqual(
            result["comparison"]["risk_trend"], "Increasing"
        )
        self.assertEqual(
            result["comparison"]["risk_change"], 17.5
        )

    def test_decreasing_risk(self):
        result = compare_batch_snapshots(
            self.current, self.previous
        )

        self.assertEqual(
            result["comparison"]["risk_trend"], "Decreasing"
        )

    def test_stable_risk(self):
        result = compare_batch_snapshots(
            self.previous, self.previous
        )

        self.assertEqual(
            result["comparison"]["risk_trend"], "Stable"
        )
        self.assertEqual(
            result["comparison"]["risk_change"], 0
        )

    def test_critical_document_change(self):
        result = compare_batch_snapshots(
            self.previous, self.current
        )

        self.assertEqual(
            result["comparison"]["critical_document_change"], 2
        )

    def test_document_and_finding_changes(self):
        result = compare_batch_snapshots(
            self.previous, self.current
        )

        comparison = result["comparison"]

        self.assertEqual(comparison["document_count_change"], 2)
        self.assertEqual(comparison["finding_count_change"], 9)

    def test_invalid_snapshot_type(self):
        with self.assertRaises(TypeError):
            compare_batch_snapshots("invalid", self.current)

    def test_missing_overview(self):
        with self.assertRaises(ValueError):
            compare_batch_snapshots(
                {"risk_distribution": {}},
                self.current
            )

    def test_missing_distribution(self):
        with self.assertRaises(ValueError):
            compare_batch_snapshots(
                {"overview": {}},
                self.current
            )

    def test_safe_score(self):
        self.assertEqual(safe_score(120), 100)
        self.assertEqual(safe_score(-10), 0)
        self.assertEqual(safe_score("invalid"), 0)

    def test_safe_count(self):
        self.assertEqual(safe_count(5), 5)
        self.assertEqual(safe_count(-3), 0)
        self.assertEqual(safe_count(True), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
