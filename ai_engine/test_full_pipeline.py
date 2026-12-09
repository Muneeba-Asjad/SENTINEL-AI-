
"""
SENTINEL AI - Full Pipeline Integration Tests
Tests advanced analysis, DLP and privacy-safe reporting.
"""

import json
import unittest

from ai_engine.advanced_security_analyzer import (
    analyze_advanced_document
)

from ai_engine.dlp_report_generator import (
    build_dlp_report
)


class TestSentinelFullPipeline(unittest.TestCase):

    def setUp(self):
        self.sample = """
        Employee Security Record
        CNIC: 35202-1234567-1
        Email: employee@example.com
        Password: MySecretPassword123
        Credit Card: 4111111111111111
        """

    def test_advanced_analysis(self):
        result = analyze_advanced_document(self.sample)

        self.assertEqual(result["status"], "success")
        self.assertIn("dlp_classification", result)
        self.assertIn("exposure_analysis", result)
        self.assertIn("threat_intelligence", result)
        self.assertIn("context_analysis", result)

    def test_dlp_classification(self):
        result = analyze_advanced_document(self.sample)

        dlp = result["dlp_classification"]

        self.assertIn(
            dlp["document_classification"],
            ["Public", "Internal", "Confidential", "Restricted"]
        )

        self.assertGreaterEqual(
            dlp["classification_score"], 0
        )

        self.assertLessEqual(
            dlp["classification_score"], 100
        )

    def test_dlp_report_generation(self):
        analysis = analyze_advanced_document(self.sample)
        report = build_dlp_report(analysis)

        self.assertIn("report_metadata", report)
        self.assertIn("policy_analysis", report)
        self.assertIn("document_classification", report)

        self.assertTrue(
            report["report_metadata"]["privacy_safe"]
        )

    def test_sensitive_values_not_in_dlp_report(self):
        analysis = analyze_advanced_document(self.sample)
        report = build_dlp_report(analysis)

        exported = json.dumps(report)

        sensitive_values = [
            "35202-1234567-1",
            "MySecretPassword123",
            "4111111111111111"
        ]

        for value in sensitive_values:
            self.assertNotIn(value, exported)

    def test_empty_document_rejected(self):
        with self.assertRaises(ValueError):
            analyze_advanced_document("   ")

    def test_invalid_input_rejected(self):
        with self.assertRaises(TypeError):
            analyze_advanced_document(None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
