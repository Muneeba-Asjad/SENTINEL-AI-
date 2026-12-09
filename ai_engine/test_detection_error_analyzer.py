
import unittest
from io import StringIO
from contextlib import redirect_stdout

from ai_engine.detection_error_analyzer import (
    analyze_detection_errors,
    print_error_report,
)


class TestDetectionErrorAnalyzer(unittest.TestCase):

    def setUp(self):
        self.text = (
            "My CNIC is 35202-1234567-1 "
            "and email is test.user@gmail.com"
        )

        self.expected = [
            {
                "type": "CNIC",
                "start": self.text.index("35202"),
                "end": self.text.index("35202") + len(
                    "35202-1234567-1"
                ),
            },
            {
                "type": "Email",
                "start": self.text.index("test.user"),
                "end": self.text.index("test.user") + len(
                    "test.user@gmail.com"
                ),
            },
        ]

        self.dataset = [
            {
                "text": self.text,
                "expected": self.expected,
            }
        ]

    def test_perfect_detection(self):
        result = analyze_detection_errors(self.dataset)
        self.assertEqual(result["false_positive_count"], 0)
        self.assertEqual(result["false_negative_count"], 0)

    def test_total_documents(self):
        result = analyze_detection_errors(self.dataset)
        self.assertEqual(result["total_documents"], 1)

    def test_expected_entity_count(self):
        result = analyze_detection_errors(self.dataset)
        self.assertEqual(result["total_expected"], 2)

    def test_predicted_entity_count(self):
        result = analyze_detection_errors(self.dataset)
        self.assertEqual(result["total_predicted"], 2)

    def test_false_positive_detection(self):
        dataset = [{"text": self.text, "expected": []}]
        result = analyze_detection_errors(dataset)

        self.assertGreater(result["false_positive_count"], 0)
        self.assertEqual(result["false_negative_count"], 0)

    def test_false_negative_detection(self):
        dataset = [{
            "text": self.text,
            "expected": [{
                "type": "UnknownType",
                "start": self.text.index("35202"),
                "end": self.text.index("35202") + 15,
            }],
        }]

        result = analyze_detection_errors(dataset)

        self.assertGreater(result["false_negative_count"], 0)
        self.assertGreater(result["false_positive_count"], 0)

    def test_category_errors(self):
        dataset = [{"text": self.text, "expected": []}]
        result = analyze_detection_errors(dataset)

        self.assertIn("cnic", result["category_errors"])
        self.assertIn("email", result["category_errors"])

    def test_document_status_correct(self):
        result = analyze_detection_errors(self.dataset)
        self.assertEqual(
            result["document_results"][0]["status"], "Correct"
        )

    def test_document_status_errors_found(self):
        dataset = [{"text": self.text, "expected": []}]
        result = analyze_detection_errors(dataset)

        self.assertEqual(
            result["document_results"][0]["status"], "Errors Found"
        )

    def test_privacy_safe(self):
        result = analyze_detection_errors(self.dataset)
        self.assertTrue(result["privacy_safe"])

        report_text = str(result)
        self.assertNotIn("35202-1234567-1", report_text)
        self.assertNotIn("test.user@gmail.com", report_text)

    def test_empty_dataset(self):
        result = analyze_detection_errors([])

        self.assertEqual(result["total_documents"], 0)
        self.assertEqual(result["false_positive_count"], 0)
        self.assertEqual(result["false_negative_count"], 0)

    def test_invalid_dataset_type(self):
        with self.assertRaises(ValueError):
            analyze_detection_errors("invalid")

    def test_invalid_document(self):
        with self.assertRaises(ValueError):
            analyze_detection_errors(["invalid"])

    def test_missing_text(self):
        with self.assertRaises(ValueError):
            analyze_detection_errors([
                {"expected": []}
            ])

    def test_expected_must_be_list(self):
        with self.assertRaises(ValueError):
            analyze_detection_errors([
                {"text": "Sample text", "expected": "invalid"}
            ])

    def test_invalid_entity_offsets(self):
        with self.assertRaises(ValueError):
            analyze_detection_errors([
                {
                    "text": "Sample text",
                    "expected": [{
                        "type": "Email",
                        "start": -1,
                        "end": 5,
                    }],
                }
            ])

    def test_offset_exceeds_text_length(self):
        with self.assertRaises(ValueError):
            analyze_detection_errors([
                {
                    "text": "Short",
                    "expected": [{
                        "type": "Email",
                        "start": 0,
                        "end": 100,
                    }],
                }
            ])

    def test_print_error_report(self):
        result = analyze_detection_errors(self.dataset)

        output = StringIO()
        with redirect_stdout(output):
            print_error_report(result)

        printed = output.getvalue()
        self.assertIn("DETECTION ERROR ANALYSIS", printed)
        self.assertIn("FALSE POSITIVES", printed.upper())
        self.assertIn("Privacy Safe", printed)

    def test_invalid_report_input(self):
        with self.assertRaises(ValueError):
            print_error_report(None)


if __name__ == "__main__":
    unittest.main()
