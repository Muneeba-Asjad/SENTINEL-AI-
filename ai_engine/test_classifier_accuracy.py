
import unittest

from ai_engine.classifier_accuracy import (
    evaluate_classifier_dataset,
    print_classifier_accuracy_report
)


class TestClassifierAccuracy(unittest.TestCase):

    def setUp(self):
        self.text = (
            "CNIC: 35202-1234567-1\n"
            "Email: test.user@gmail.com"
        )

        cnic = "35202-1234567-1"
        email = "test.user@gmail.com"

        self.dataset = [
            {
                "text": self.text,
                "expected": [
                    {
                        "type": "CNIC",
                        "start": self.text.index(cnic),
                        "end": self.text.index(cnic) + len(cnic)
                    },
                    {
                        "type": "Email",
                        "start": self.text.index(email),
                        "end": self.text.index(email) + len(email)
                    }
                ]
            }
        ]

    def test_real_classifier_detection(self):
        result = evaluate_classifier_dataset(self.dataset)

        self.assertEqual(
            result["overview"]["total_documents"], 1
        )

        self.assertEqual(
            result["micro_average"]["true_positive"], 2
        )

    def test_perfect_precision(self):
        result = evaluate_classifier_dataset(self.dataset)

        self.assertEqual(
            result["micro_average"]["precision"], 100.0
        )

    def test_perfect_recall(self):
        result = evaluate_classifier_dataset(self.dataset)

        self.assertEqual(
            result["micro_average"]["recall"], 100.0
        )

    def test_perfect_f1(self):
        result = evaluate_classifier_dataset(self.dataset)

        self.assertEqual(
            result["micro_average"]["f1_score"], 100.0
        )

    def test_category_metrics_exist(self):
        result = evaluate_classifier_dataset(self.dataset)

        self.assertIn("cnic", result["category_metrics"])
        self.assertIn("email", result["category_metrics"])

    def test_classifier_name(self):
        result = evaluate_classifier_dataset(self.dataset)

        self.assertEqual(
            result["classifier"],
            "SENTINEL AI classify_text"
        )

    def test_privacy_safe(self):
        result = evaluate_classifier_dataset(self.dataset)

        self.assertTrue(result["privacy_safe"])

        self.assertNotIn(
            "test.user@gmail.com",
            str(result)
        )

    def test_empty_dataset(self):
        with self.assertRaises(ValueError):
            evaluate_classifier_dataset([])

    def test_invalid_dataset_type(self):
        with self.assertRaises(TypeError):
            evaluate_classifier_dataset("invalid")

    def test_missing_text(self):
        with self.assertRaises(ValueError):
            evaluate_classifier_dataset([
                {"expected": []}
            ])

    def test_invalid_expected(self):
        with self.assertRaises(ValueError):
            evaluate_classifier_dataset([
                {"text": "sample", "expected": "invalid"}
            ])

    def test_empty_text(self):
        result = evaluate_classifier_dataset([
            {"text": "", "expected": []}
        ])

        self.assertEqual(
            result["overview"]["total_documents"], 1
        )

        self.assertEqual(
            result["micro_average"]["true_positive"], 0
        )

    def test_print_report(self):
        result = evaluate_classifier_dataset(self.dataset)
        print_classifier_accuracy_report(result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
