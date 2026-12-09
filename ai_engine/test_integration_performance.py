
import unittest
from unittest.mock import patch

from ai_engine.integration_manager import analyze_document
from ai_engine.performance_monitor import (
    clear_performance_history,
    get_performance_history,
    get_performance_summary
)


class TestIntegrationPerformance(unittest.TestCase):

    def setUp(self):
        clear_performance_history()

    def test_successful_analysis_records_performance(self):
        report = analyze_document(
            "Contact email: test@example.com",
            enable_nlp=False
        )

        self.assertIn("performance", report)
        self.assertEqual(report["performance"]["status"], "success")
        self.assertGreaterEqual(
            report["performance"]["execution_time_seconds"], 0
        )

    def test_successful_analysis_updates_history(self):
        analyze_document(
            "Contact email: test@example.com",
            enable_nlp=False
        )

        history = get_performance_history()

        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["operation"], "document_analysis")
        self.assertEqual(history[0]["status"], "success")

    def test_failed_analysis_records_performance(self):
        with self.assertRaises(ValueError):
            analyze_document("")

        history = get_performance_history()

        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["status"], "failed")

    def test_invalid_text_records_failure(self):
        with self.assertRaises(TypeError):
            analyze_document(None)

        history = get_performance_history()
        self.assertEqual(history[0]["status"], "failed")

    def test_performance_memory_structure(self):
        report = analyze_document(
            "Employee email: test@example.com",
            enable_nlp=False
        )

        memory = report["performance"]["memory_usage"]

        self.assertIn("current_memory_mb", memory)
        self.assertIn("peak_memory_mb", memory)

    def test_summary_after_analysis(self):
        analyze_document(
            "Employee email: test@example.com",
            enable_nlp=False
        )

        summary = get_performance_summary()

        self.assertEqual(summary["total_operations"], 1)
        self.assertEqual(summary["successful_operations"], 1)

    def test_invalid_masking_strategy_records_failure(self):
        with self.assertRaises(ValueError):
            analyze_document(
                "Test document",
                masking_strategy="invalid",
                enable_nlp=False
            )

        history = get_performance_history()
        self.assertEqual(history[0]["status"], "failed")


if __name__ == "__main__":
    unittest.main()
