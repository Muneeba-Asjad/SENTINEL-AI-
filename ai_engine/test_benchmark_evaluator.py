
import unittest
from io import StringIO
from contextlib import redirect_stdout

from ai_engine.benchmark_evaluator import (
    run_detection_benchmark,
    print_benchmark_report,
)


class TestDetectionBenchmark(unittest.TestCase):

    def setUp(self):
        self.cnic_text = "CNIC: 35202-1234567-1"
        self.email_text = "Email: test.user@gmail.com"

        self.suites = [
            {
                "name": "CNIC Dataset",
                "dataset": [
                    {
                        "text": self.cnic_text,
                        "expected": [
                            {
                                "type": "CNIC",
                                "start": self.cnic_text.index("35202"),
                                "end": self.cnic_text.index("35202")
                                + len("35202-1234567-1"),
                            }
                        ],
                    }
                ],
            },
            {
                "name": "Email Dataset",
                "dataset": [
                    {
                        "text": self.email_text,
                        "expected": [
                            {
                                "type": "Email",
                                "start": self.email_text.index("test.user"),
                                "end": self.email_text.index("test.user")
                                + len("test.user@gmail.com"),
                            }
                        ],
                    }
                ],
            },
        ]

    def test_multiple_suites(self):
        result = run_detection_benchmark(self.suites)
        self.assertEqual(result["total_suites"], 2)
        self.assertEqual(len(result["suite_results"]), 2)

    def test_total_documents(self):
        result = run_detection_benchmark(self.suites)
        self.assertEqual(result["total_documents"], 2)

    def test_overall_metrics_exist(self):
        result = run_detection_benchmark(self.suites)
        self.assertIn("precision", result["overall_metrics"])
        self.assertIn("recall", result["overall_metrics"])
        self.assertIn("f1_score", result["overall_metrics"])

    def test_perfect_detection(self):
        result = run_detection_benchmark(self.suites)
        self.assertEqual(
            result["overall_metrics"]["precision"], 100.0
        )
        self.assertEqual(
            result["overall_metrics"]["recall"], 100.0
        )
        self.assertEqual(
            result["overall_metrics"]["f1_score"], 100.0
        )

    def test_suite_names(self):
        result = run_detection_benchmark(self.suites)
        names = [item["name"] for item in result["suite_results"]]
        self.assertEqual(names, ["CNIC Dataset", "Email Dataset"])

    def test_privacy_safe(self):
        result = run_detection_benchmark(self.suites)
        self.assertTrue(result["privacy_safe"])

    def test_weak_threshold(self):
        result = run_detection_benchmark(
            self.suites, weak_f1_threshold=90
        )
        self.assertEqual(result["weak_f1_threshold"], 90)

    def test_invalid_input_type(self):
        with self.assertRaises(ValueError):
            run_detection_benchmark("invalid")

    def test_empty_suites(self):
        with self.assertRaises(ValueError):
            run_detection_benchmark([])

    def test_missing_suite_name(self):
        with self.assertRaises(ValueError):
            run_detection_benchmark([
                {"dataset": self.suites[0]["dataset"]}
            ])

    def test_empty_dataset(self):
        with self.assertRaises(ValueError):
            run_detection_benchmark([
                {"name": "Empty", "dataset": []}
            ])

    def test_duplicate_suite_names(self):
        with self.assertRaises(ValueError):
            run_detection_benchmark([
                self.suites[0],
                {
                    "name": "cnic dataset",
                    "dataset": self.suites[0]["dataset"],
                },
            ])

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            run_detection_benchmark(
                self.suites, weak_f1_threshold=150
            )

    def test_print_report(self):
        result = run_detection_benchmark(self.suites)

        output = StringIO()
        with redirect_stdout(output):
            print_benchmark_report(result)

        self.assertIn("DETECTION BENCHMARK", output.getvalue())
        self.assertIn("OVERALL PERFORMANCE", output.getvalue())

    def test_invalid_report_input(self):
        with self.assertRaises(ValueError):
            print_benchmark_report(None)


if __name__ == "__main__":
    unittest.main()
