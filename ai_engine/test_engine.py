
"""
SENTINEL AI - Automated AI Engine Testing

Features:
1. Sensitive data detection tests
2. False-positive checks
3. Masking validation
4. Risk assessment validation
5. Automated pass/fail report
6. Detection accuracy calculation
"""

import unittest

from ai_engine.classifier import classify_text
from ai_engine.masking import mask_document
from ai_engine.risk_assessment import calculate_advanced_risk


class TestSentinelAI(unittest.TestCase):

    def setUp(self):
        self.sample_text = (
            "CNIC: 35202-1234567-1\n"
            "Email: test@gmail.com\n"
            "Phone: 03001234567\n"
            "Password: MySecret123\n"
        )

        self.findings = classify_text(self.sample_text)

        self.detected_types = {
            finding.get("type")
            for finding in self.findings
        }

    def test_cnic_detection(self):
        self.assertIn("CNIC", self.detected_types)

    def test_email_detection(self):
        self.assertIn("Email", self.detected_types)

    def test_phone_detection(self):
        self.assertIn("Phone Number", self.detected_types)

    def test_password_detection(self):
        self.assertIn("Password", self.detected_types)

    def test_finding_positions(self):
        for finding in self.findings:
            self.assertIn("start", finding)
            self.assertIn("end", finding)
            self.assertGreater(finding["end"], finding["start"])

            self.assertEqual(
                self.sample_text[finding["start"]:finding["end"]],
                finding["value"]
            )

    def test_masking(self):
        result = mask_document(
            self.sample_text,
            self.findings,
            strategy="type_specific"
        )

        masked_text = result["masked_text"]

        self.assertNotIn("35202-1234567-1", masked_text)
        self.assertNotIn("test@gmail.com", masked_text)
        self.assertNotIn("MySecret123", masked_text)

        self.assertGreater(result["total_masked"], 0)

    def test_risk_assessment(self):
        report = calculate_advanced_risk(self.findings)

        self.assertGreaterEqual(report["risk_score"], 0)
        self.assertLessEqual(report["risk_score"], 100)

        self.assertIn(
            report["risk_level"],
            ["Low", "Medium", "High", "Critical"]
        )

    def test_empty_document(self):
        findings = classify_text("This is a normal document.")

        report = calculate_advanced_risk(findings)

        self.assertEqual(report["risk_score"], 0)
        self.assertEqual(report["risk_level"], "Low")

    def test_no_sensitive_data_in_masking_log(self):
        result = mask_document(
            self.sample_text,
            self.findings
        )

        for log in result["masking_log"]:
            self.assertNotIn("value", log)
            self.assertNotIn("original_value", log)


def run_accuracy_evaluation():
    """
    Evaluate detection against a small manually labelled test dataset.

    Accuracy here means exact expected-type detection accuracy,
    not a general real-world model accuracy claim.
    """

    test_cases = [
        {
            "text": "CNIC: 35202-1234567-1",
            "expected": "CNIC"
        },
        {
            "text": "Email: test@gmail.com",
            "expected": "Email"
        },
        {
            "text": "Phone: 03001234567",
            "expected": "Phone Number"
        },
        {
            "text": "Password: MySecret123",
            "expected": "Password"
        },
        {
            "text": "Normal text without sensitive information.",
            "expected": None
        }
    ]

    correct = 0

    print("\nSENTINEL AI - DETECTION EVALUATION")
    print("=" * 45)

    for index, case in enumerate(test_cases, start=1):

        findings = classify_text(case["text"])

        detected_types = {
            finding.get("type")
            for finding in findings
        }

        expected = case["expected"]

        if expected is None:
            passed = len(findings) == 0
        else:
            passed = expected in detected_types

        if passed:
            correct += 1

        print(
            f"Test {index}: "
            f"{'PASS' if passed else 'FAIL'}"
        )

    accuracy = (correct / len(test_cases)) * 100

    print("-" * 45)
    print(f"Correct Tests: {correct}/{len(test_cases)}")
    print(f"Test Accuracy: {accuracy:.2f}%")

    return accuracy


if __name__ == "__main__":

    print("\nRUNNING SENTINEL AI AUTOMATED TESTS")
    print("=" * 45)

    unittest.main(
        argv=["test_engine.py"],
        exit=False,
        verbosity=2
    )

    run_accuracy_evaluation()
