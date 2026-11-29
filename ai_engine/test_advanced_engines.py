
"""
SENTINEL AI - Advanced Engine Testing Suite

Tests:
1. Exposure correlation
2. Threat intelligence
3. Context analysis
4. IP intelligence
5. Sensitive value privacy
6. Empty input handling
"""

import unittest

from ai_engine.classifier import classify_text
from ai_engine.exposure_analysis import analyze_document_exposure
from ai_engine.threat_intelligence import (
    analyze_threat_intelligence,
    identify_ip_threat
)
from ai_engine.context_analyzer import (
    analyze_document_context
)


class TestAdvancedSecurityEngines(unittest.TestCase):

    def setUp(self):
        self.sample_text = (
            "Employee Record\n"
            "CNIC: 35202-1234567-1\n"
            "Password: MySecretPassword123\n"
            "Email: employee@example.com\n"
        )

        self.findings = classify_text(self.sample_text)

    def test_classifier_detects_sensitive_data(self):

        detected_types = {
            item.get("type")
            for item in self.findings
        }

        self.assertIn("CNIC", detected_types)
        self.assertIn("Password", detected_types)
        self.assertIn("Email", detected_types)

    def test_exposure_correlation(self):

        result = analyze_document_exposure(
            self.sample_text,
            self.findings
        )

        self.assertEqual(result["status"], "success")
        self.assertGreaterEqual(result["total_alerts"], 0)
        self.assertIn("overall_severity", result)

    def test_threat_intelligence(self):

        result = analyze_threat_intelligence(
            self.findings
        )

        self.assertEqual(result["status"], "success")
        self.assertGreater(result["total_analyzed"], 0)
        self.assertIn(
            result["threat_level"],
            ["Low", "Medium", "High", "Critical"]
        )

    def test_ip_intelligence_private_address(self):

        result = identify_ip_threat("192.168.1.10")

        self.assertIsNotNone(result)
        self.assertEqual(
            result["classification"],
            "Private IP"
        )

    def test_ip_intelligence_public_address(self):

        result = identify_ip_threat("8.8.8.8")

        self.assertIsNotNone(result)
        self.assertEqual(
            result["classification"],
            "Public IP"
        )

    def test_invalid_ip_address(self):

        result = identify_ip_threat("not-an-ip")

        self.assertIsNone(result)

    def test_context_analysis(self):

        result = analyze_document_context(
            self.sample_text,
            self.findings
        )

        self.assertEqual(result["status"], "success")
        self.assertGreater(
            result["total_findings_analyzed"],
            0
        )

        categories = result["context_category_summary"]

        self.assertIn("Credential Context", categories)
        self.assertIn("Identity Context", categories)

    def test_threat_report_does_not_expose_values(self):

        result = analyze_threat_intelligence(
            self.findings
        )

        output = repr(result)

        self.assertNotIn(
            "MySecretPassword123",
            output
        )

        self.assertNotIn(
            "35202-1234567-1",
            output
        )

    def test_exposure_report_does_not_expose_values(self):

        result = analyze_document_exposure(
            self.sample_text,
            self.findings
        )

        output = repr(result)

        self.assertNotIn(
            "MySecretPassword123",
            output
        )

        self.assertNotIn(
            "35202-1234567-1",
            output
        )

    def test_empty_exposure_analysis(self):

        result = analyze_document_exposure("", [])

        self.assertEqual(result["total_alerts"], 0)
        self.assertEqual(result["overall_score"], 0)

    def test_empty_threat_analysis(self):

        result = analyze_threat_intelligence([])

        self.assertEqual(result["total_analyzed"], 0)
        self.assertEqual(result["threat_level"], "Low")


if __name__ == "__main__":

    unittest.main(verbosity=2)
