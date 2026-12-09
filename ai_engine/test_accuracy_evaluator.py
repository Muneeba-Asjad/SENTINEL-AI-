
import unittest

from ai_engine.accuracy_evaluator import (
    evaluate_detection,
    evaluate_dataset,
    print_accuracy_report
)


class TestAccuracyEvaluator(unittest.TestCase):

    def setUp(self):
        self.expected = [
            {"type": "CNIC", "start": 0, "end": 13},
            {"type": "Email", "start": 20, "end": 35}
        ]

        self.predicted = [
            {"type": "CNIC", "start": 0, "end": 13},
            {"type": "Email", "start": 20, "end": 35}
        ]

    def test_perfect_detection(self):
        result = evaluate_detection(
            self.expected, self.predicted
        )

        self.assertEqual(result["true_positive"], 2)
        self.assertEqual(result["false_positive"], 0)
        self.assertEqual(result["false_negative"], 0)
        self.assertEqual(result["f1_score"], 100.0)

    def test_false_positive(self):
        predicted = self.predicted + [
            {"type": "Phone", "start": 40, "end": 52}
        ]

        result = evaluate_detection(self.expected, predicted)

        self.assertEqual(result["false_positive"], 1)

    def test_false_negative(self):
        result = evaluate_detection(
            self.expected, self.expected[:1]
        )

        self.assertEqual(result["false_negative"], 1)

    def test_wrong_entity_type(self):
        predicted = [
            {"type": "Phone", "start": 0, "end": 13}
        ]

        result = evaluate_detection(
            self.expected[:1], predicted
        )

        self.assertEqual(result["true_positive"], 0)
        self.assertEqual(result["false_positive"], 1)
        self.assertEqual(result["false_negative"], 1)

    def test_case_insensitive_type(self):
        predicted = [
            {"type": "cnic", "start": 0, "end": 13}
        ]

        result = evaluate_detection(
            self.expected[:1], predicted
        )

        self.assertEqual(result["true_positive"], 1)

    def test_invalid_expected_input(self):
        with self.assertRaises(TypeError):
            evaluate_detection("invalid", [])

    def test_invalid_offsets(self):
        with self.assertRaises(ValueError):
            evaluate_detection(
                [{"type": "CNIC", "start": -1, "end": 13}],
                []
            )

    def test_invalid_entity_type(self):
        with self.assertRaises(ValueError):
            evaluate_detection(
                [{"type": "", "start": 0, "end": 10}],
                []
            )

    def test_dataset_metrics(self):
        dataset = [
            {
                "expected": self.expected,
                "predicted": self.predicted
            }
        ]

        result = evaluate_dataset(dataset)

        self.assertEqual(
            result["micro_average"]["f1_score"], 100.0
        )

        self.assertEqual(
            result["overview"]["total_documents"], 1
        )

    def test_empty_dataset_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_dataset([])

    def test_invalid_dataset_type(self):
        with self.assertRaises(TypeError):
            evaluate_dataset("invalid")

    def test_privacy_safe(self):
        result = evaluate_dataset([
            {
                "expected": self.expected,
                "predicted": self.predicted
            }
        ])

        self.assertTrue(result["privacy_safe"])

        self.assertNotIn(
            "value",
            str(result["category_metrics"]).lower()
        )

    def test_empty_entities(self):
        result = evaluate_detection([], [])

        self.assertEqual(result["true_positive"], 0)
        self.assertEqual(result["f1_score"], 0.0)

    def test_print_report(self):
        result = evaluate_dataset([
            {
                "expected": self.expected,
                "predicted": self.predicted
            }
        ])

        print_accuracy_report(result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
