
import unittest

from ai_engine.classifier import (
    validate_classifier_configuration,
    is_valid_credit_card,
    is_valid_bank_account,
    is_valid_date,
    get_ip_type,
    validate_finding,
    get_text_position,
    calculate_confidence,
    get_confidence_level,
    classify_text,
    assess_password_strength,
    get_risk_level,
    calculate_finding_risk,
    calculate_risk,
    calculate_document_risk,
    get_category_summary,
    get_category_statistics,
    find_overlapping_findings,
    explain_finding_risk,
    explain_document_risk,
    generate_explainable_report,
    get_classification_summary,
)


class TestClassifier(unittest.TestCase):

    def test_configuration_is_valid(self):
        self.assertTrue(validate_classifier_configuration())

    def test_valid_credit_card(self):
        self.assertTrue(is_valid_credit_card("4111111111111111"))

    def test_invalid_credit_card(self):
        self.assertFalse(is_valid_credit_card("1234567890123456"))

    def test_valid_bank_account(self):
        self.assertTrue(is_valid_bank_account("123456789012"))

    def test_invalid_bank_account(self):
        self.assertFalse(is_valid_bank_account("12345"))

    def test_valid_date(self):
        self.assertTrue(is_valid_date("15/08/2004"))

    def test_invalid_date(self):
        self.assertFalse(is_valid_date("31/02/2004"))

    def test_private_ip(self):
        self.assertEqual(get_ip_type("192.168.1.1"), "Private")

    def test_loopback_ip(self):
        self.assertEqual(get_ip_type("127.0.0.1"), "Loopback")

    def test_public_ip(self):
        self.assertEqual(get_ip_type("8.8.8.8"), "Public")

    def test_invalid_ip(self):
        self.assertIsNone(get_ip_type("999.999.999.999"))

    def test_valid_cnic(self):
        self.assertTrue(
            validate_finding("CNIC", "35202-1234567-1")
        )

    def test_invalid_cnic(self):
        self.assertFalse(
            validate_finding("CNIC", "12345-123-1")
        )

    def test_text_position(self):
        text = "Hello\nWorld"
        self.assertEqual(get_text_position(text, 6), (2, 1))

    def test_confidence_score(self):
        score = calculate_confidence(
            "Email",
            "test.user@gmail.com",
            "Email: test.user@gmail.com"
        )
        self.assertGreaterEqual(score, 0.95)
        self.assertLessEqual(score, 0.99)

    def test_confidence_level(self):
        self.assertEqual(get_confidence_level(0.98), "Very High")
        self.assertEqual(get_confidence_level(0.90), "High")
        self.assertEqual(get_confidence_level(0.75), "Medium")
        self.assertEqual(get_confidence_level(0.40), "Low")

    def test_detect_email(self):
        findings = classify_text("Email: test.user@gmail.com")
        self.assertIn("Email", [f["type"] for f in findings])

    def test_detect_cnic(self):
        findings = classify_text("CNIC: 35202-1234567-1")
        self.assertIn("CNIC", [f["type"] for f in findings])

    def test_detect_phone(self):
        findings = classify_text("Phone: 03001234567")
        self.assertIn("Phone Number", [f["type"] for f in findings])

    def test_detect_password(self):
        findings = classify_text("Password: MySecret123")
        passwords = [f for f in findings if f["type"] == "Password"]
        self.assertTrue(passwords)
        self.assertEqual(passwords[0]["value"], "MySecret123")

    def test_detect_api_key(self):
        findings = classify_text("api_key: demo_key_123456789")
        self.assertIn("API Key", [f["type"] for f in findings])

    def test_detect_private_ip(self):
        findings = classify_text("Server: 192.168.1.10")
        ips = [f for f in findings if f["type"] == "IPv4 Address"]
        self.assertTrue(ips)
        self.assertEqual(ips[0]["ip_type"], "Private")

    def test_detect_confidential_data(self):
        findings = classify_text("CONFIDENTIAL")
        self.assertIn(
            "Confidential Data",
            [f["type"] for f in findings]
        )

    def test_empty_text(self):
        self.assertEqual(classify_text(""), [])
        self.assertEqual(classify_text("   "), [])

    def test_non_string_input(self):
        with self.assertRaises(TypeError):
            classify_text(None)

    def test_finding_positions(self):
        text = "Email: test.user@gmail.com"
        findings = classify_text(text)
        email = next(f for f in findings if f["type"] == "Email")

        self.assertEqual(
            text[email["start"]:email["end"]],
            email["value"]
        )
        self.assertIn("line", email)
        self.assertIn("column", email)

    def test_password_strength(self):
        result = assess_password_strength("StrongPass@123")
        self.assertEqual(result["strength"], "Strong")

    def test_weak_password(self):
        result = assess_password_strength("abc")
        self.assertEqual(result["strength"], "Weak")
        self.assertTrue(result["issues"])

    def test_risk_levels(self):
        self.assertEqual(get_risk_level(95), "Critical")
        self.assertEqual(get_risk_level(75), "High")
        self.assertEqual(get_risk_level(50), "Medium")
        self.assertEqual(get_risk_level(20), "Low")

    def test_password_risk(self):
        finding = {
            "type": "Password",
            "value": "weak",
            "confidence": 0.95
        }
        result = calculate_finding_risk(finding)
        self.assertEqual(result["risk_level"], "Critical")
        self.assertEqual(result["risk_score"], 100)

    def test_calculate_risk(self):
        findings = classify_text("Email: test.user@gmail.com")
        results = calculate_risk(findings)

        self.assertTrue(results)
        self.assertIn("risk_score", results[0])
        self.assertIn("risk_level", results[0])

    def test_empty_document_risk(self):
        result = calculate_document_risk([])
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "Low")

    def test_document_risk_with_findings(self):
        findings = classify_text("Password: StrongPass@123")
        results = calculate_risk(findings)
        document = calculate_document_risk(results)

        self.assertGreater(document["risk_score"], 0)
        self.assertEqual(document["total_findings"], len(results))

    def test_category_summary(self):
        findings = classify_text("Email: test.user@gmail.com")
        summary = get_category_summary(findings)

        self.assertEqual(summary["Contact Information"], 1)

    def test_category_statistics(self):
        findings = classify_text(
            "Email: test.user@gmail.com\n"
            "Phone: 03001234567"
        )
        stats = get_category_statistics(findings)

        self.assertEqual(stats["total_findings"], 2)
        self.assertIn("category_statistics", stats)
        self.assertIn("type_statistics", stats)

    def test_overlap_detection(self):
        findings = [
            {"type": "Email", "value": "test@gmail.com",
             "start": 0, "end": 15},
            {"type": "Other", "value": "test",
             "start": 0, "end": 4}
        ]

        overlaps = find_overlapping_findings(findings)
        self.assertEqual(len(overlaps), 1)

    def test_explain_finding_masks_value(self):
        finding = {
            "type": "Email",
            "category": "Contact Information",
            "value": "test.user@gmail.com",
            "risk_score": 45,
            "risk_level": "Medium",
            "confidence": 0.99,
            "risk_factors": []
        }

        result = explain_finding_risk(finding)

        self.assertIn("masked_value", result)
        self.assertNotEqual(result["masked_value"], finding["value"])
        self.assertIn("recommended_actions", result)

    def test_explain_document_risk(self):
        findings = classify_text("Email: test.user@gmail.com")
        results = calculate_risk(findings)
        report = explain_document_risk(results)

        self.assertIn("document_risk_level", report)
        self.assertIn("severity_counts", report)
        self.assertIn("recommended_actions", report)

    def test_empty_explainable_report(self):
        report = explain_document_risk([])

        self.assertEqual(report["total_findings"], 0)
        self.assertEqual(report["document_risk_level"], "Low")

    def test_generate_text_report(self):
        findings = classify_text("Email: test.user@gmail.com")
        results = calculate_risk(findings)
        document = calculate_document_risk(results)

        report = generate_explainable_report(results, document)

        self.assertIn("EXPLAINABLE RISK REPORT", report)
        self.assertIn("DOCUMENT-LEVEL RECOMMENDATIONS", report)

    def test_complete_classification_summary(self):
        text = (
            "CNIC: 35202-1234567-1\n"
            "Email: test.user@gmail.com"
        )

        summary = get_classification_summary(text)

        self.assertIn("findings", summary)
        self.assertIn("document_risk", summary)
        self.assertIn("category_summary", summary)
        self.assertIn("explainable_analysis", summary)


if __name__ == "__main__":
    unittest.main()
