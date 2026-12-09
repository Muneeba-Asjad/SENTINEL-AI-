
import unittest
from unittest.mock import patch

from ai_engine.confidence_analyzer import (
    normalize_confidence,
    get_confidence_level,
    analyze_detection_confidence,
    print_confidence_report,
)


class TestConfidenceAnalyzer(unittest.TestCase):

    def test_normalize_decimal(self):
        self.assertEqual(normalize_confidence(0.95), 95.0)

    def test_normalize_percentage(self):
        self.assertEqual(normalize_confidence(85), 85.0)

    def test_normalize_zero(self):
        self.assertEqual(normalize_confidence(0), 0.0)

    def test_normalize_invalid(self):
        self.assertIsNone(normalize_confidence("invalid"))

    def test_normalize_none(self):
        self.assertIsNone(normalize_confidence(None))

    def test_normalize_out_of_range(self):
        self.assertIsNone(normalize_confidence(150))

    def test_normalize_boolean(self):
        self.assertIsNone(normalize_confidence(True))

    def test_high_level(self):
        self.assertEqual(get_confidence_level(90), "High")

    def test_medium_level(self):
        self.assertEqual(get_confidence_level(65), "Medium")

    def test_low_level(self):
        self.assertEqual(get_confidence_level(30), "Low")

    def test_unknown_level(self):
        self.assertEqual(get_confidence_level(None), "Unknown")

    @patch(
        "ai_engine.confidence_analyzer.classify_text",
        return_value=[
            {"type": "CNIC", "value": "35202-1234567-1",
             "confidence": 0.95},
            {"type": "Email", "value": "test@example.com",
             "confidence": 75},
            {"type": "Phone Number", "value": "1234567890",
             "confidence": 0.30},
            {"type": "Password", "value": "secret"},
        ],
    )
    def test_analyze_distribution(self, mock_classifier):
        result = analyze_detection_confidence("Sample document")

        self.assertEqual(result["total_findings"], 4)
        self.assertEqual(result["confidence_distribution"]["High"], 1)
        self.assertEqual(result["confidence_distribution"]["Medium"], 1)
        self.assertEqual(result["confidence_distribution"]["Low"], 1)
        self.assertEqual(result["confidence_distribution"]["Unknown"], 1)

    @patch(
        "ai_engine.confidence_analyzer.classify_text",
        return_value=[
            {"type": "CNIC", "confidence": 0.90},
            {"type": "Email", "confidence": 0.80},
        ],
    )
    def test_average_confidence(self, mock_classifier):
        result = analyze_detection_confidence("Sample document")
        self.assertEqual(result["average_confidence"], 85.0)

    @patch(
        "ai_engine.confidence_analyzer.classify_text",
        return_value=[],
    )
    def test_empty_findings(self, mock_classifier):
        result = analyze_detection_confidence("Sample document")
        self.assertEqual(result["total_findings"], 0)
        self.assertIsNone(result["average_confidence"])

    def test_invalid_text(self):
        with self.assertRaises(ValueError):
            analyze_detection_confidence("")

    def test_none_text(self):
        with self.assertRaises(ValueError):
            analyze_detection_confidence(None)

    @patch(
        "ai_engine.confidence_analyzer.classify_text",
        return_value="invalid",
    )
    def test_invalid_classifier_output(self, mock_classifier):
        with self.assertRaises(ValueError):
            analyze_detection_confidence("Sample document")

    @patch(
        "ai_engine.confidence_analyzer.classify_text",
        return_value=[None],
    )
    def test_invalid_finding(self, mock_classifier):
        with self.assertRaises(ValueError):
            analyze_detection_confidence("Sample document")

    @patch(
        "ai_engine.confidence_analyzer.classify_text",
        return_value=[
            {"type": "CNIC", "value": "35202-1234567-1",
             "confidence": 0.95}
        ],
    )
    def test_privacy_safe(self, mock_classifier):
        result = analyze_detection_confidence("Sample document")

        self.assertTrue(result["privacy_safe"])
        self.assertNotIn(
            "35202-1234567-1",
            str(result),
        )

    def test_print_report(self):
        report = {
            "total_findings": 1,
            "average_confidence": 90.0,
            "scored_findings": 1,
            "unscored_findings": 0,
            "confidence_distribution": {
                "High": 1,
                "Medium": 0,
                "Low": 0,
                "Unknown": 0,
            },
            "findings": [
                {
                    "entity_type": "CNIC",
                    "confidence": 90.0,
                    "confidence_level": "High",
                }
            ],
            "privacy_safe": True,
            "disclaimer": "Test report",
        }

        print_confidence_report(report)

    def test_invalid_report(self):
        with self.assertRaises(ValueError):
            print_confidence_report(None)


if __name__ == "__main__":
    unittest.main()
