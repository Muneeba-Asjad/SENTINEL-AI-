import unittest

from ai_engine.performance_monitor import (
    record_performance,
    get_performance_history,
    get_performance_summary,
    clear_performance_history,
    monitor_performance,
    get_memory_usage
)


class TestPerformanceMonitor(unittest.TestCase):

    def setUp(self):
        clear_performance_history()

    def test_record_performance(self):
        record = record_performance("classifier", 0.25)
        self.assertEqual(record["operation"], "classifier")
        self.assertEqual(record["status"], "success")

    def test_invalid_operation(self):
        with self.assertRaises(ValueError):
            record_performance("", 0.2)

    def test_invalid_execution_time(self):
        with self.assertRaises(ValueError):
            record_performance("classifier", -1)

    def test_boolean_execution_time_rejected(self):
        with self.assertRaises(ValueError):
            record_performance("classifier", True)

    def test_invalid_status(self):
        with self.assertRaises(ValueError):
            record_performance("classifier", 0.2, "unknown")

    def test_history(self):
        record_performance("classifier", 0.2)
        self.assertEqual(len(get_performance_history()), 1)

    def test_summary(self):
        record_performance("classifier", 0.2)
        record_performance("risk_assessment", 0.4, "failed")

        summary = get_performance_summary()

        self.assertEqual(summary["total_operations"], 2)
        self.assertEqual(summary["successful_operations"], 1)
        self.assertEqual(summary["failed_operations"], 1)
        self.assertAlmostEqual(
            summary["average_execution_time"], 0.3
        )

    def test_empty_summary(self):
        summary = get_performance_summary()
        self.assertEqual(summary["total_operations"], 0)

    def test_decorator_success(self):
        @monitor_performance("test_operation")
        def sample():
            return "completed"

        self.assertEqual(sample(), "completed")
        self.assertEqual(len(get_performance_history()), 1)

    def test_decorator_failure(self):
        @monitor_performance("failed_operation")
        def sample():
            raise RuntimeError("Test error")

        with self.assertRaises(RuntimeError):
            sample()

        history = get_performance_history()
        self.assertEqual(history[0]["status"], "failed")

    def test_memory_usage_structure(self):
        memory = get_memory_usage()
        self.assertIn("current_memory_mb", memory)
        self.assertIn("peak_memory_mb", memory)

    def test_clear_history(self):
        record_performance("classifier", 0.2)
        self.assertTrue(clear_performance_history())
        self.assertEqual(len(get_performance_history()), 0)


if __name__ == "__main__":
    unittest.main()