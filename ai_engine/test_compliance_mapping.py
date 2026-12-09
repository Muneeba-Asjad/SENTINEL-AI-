
import unittest

from ai_engine.compliance_mapping import (
    FRAMEWORKS,
    map_finding_to_compliance,
    analyze_compliance,
    print_compliance_report
)


class TestComplianceMapping(unittest.TestCase):

    def setUp(self):
        self.findings = [
            {"type": "Password"},
            {"type": "CNIC"},
            {"type": "Credit Card"},
            {"type": "Email"},
            {"type": "API Key"}
        ]

    def test_password_mapping(self):
        result = map_finding_to_compliance(
            {"type": "Password"}
        )
        self.assertIsNotNone(result)
        self.assertIn(
            "GDPR",
            result["framework_mappings"]
        )

    def test_credit_card_pci_mapping(self):
        result = map_finding_to_compliance(
            {"type": "Credit Card"}
        )
        self.assertTrue(
            result["framework_mappings"]["PCI DSS"]
        )

    def test_cnic_mapping(self):
        result = map_finding_to_compliance(
            {"type": "CNIC"}
        )
        self.assertTrue(
            result["framework_mappings"]["GDPR"]
        )

    def test_api_key_mapping(self):
        result = map_finding_to_compliance(
            {"type": "API Key"}
        )
        self.assertIsNotNone(result)

    def test_all_frameworks_present(self):
        result = map_finding_to_compliance(
            {"type": "Password"}
        )
        for framework in FRAMEWORKS:
            self.assertIn(
                framework,
                result["framework_mappings"]
            )

    def test_unknown_type(self):
        result = map_finding_to_compliance(
            {"type": "Unknown Data"}
        )
        self.assertIsNone(result)

    def test_invalid_finding(self):
        result = map_finding_to_compliance("invalid")
        self.assertIsNone(result)

    def test_total_findings(self):
        result = analyze_compliance(self.findings)
        self.assertEqual(result["total_findings"], 5)

    def test_mapped_findings(self):
        result = analyze_compliance(self.findings)
        self.assertEqual(result["mapped_findings"], 5)

    def test_framework_summary(self):
        result = analyze_compliance(self.findings)

        for framework in FRAMEWORKS:
            self.assertIn(
                framework,
                result["framework_summary"]
            )

    def test_unmapped_types(self):
        result = analyze_compliance([
            {"type": "Unknown Data"}
        ])
        self.assertIn(
            "Unknown Data",
            result["unmapped_types"]
        )

    def test_empty_findings(self):
        result = analyze_compliance([])
        self.assertEqual(result["total_findings"], 0)
        self.assertEqual(result["mapped_findings"], 0)

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            analyze_compliance("invalid")

    def test_sensitive_values_not_exposed(self):
        result = analyze_compliance([
            {
                "type": "Password",
                "value": "SECRET_PASSWORD_123"
            }
        ])

        self.assertNotIn(
            "SECRET_PASSWORD_123",
            str(result)
        )

    def test_privacy_flag(self):
        result = analyze_compliance(self.findings)
        self.assertTrue(result["privacy_safe"])

    def test_compliance_disclaimer(self):
        result = analyze_compliance(self.findings)
        self.assertIn(
            "does not establish legal compliance",
            result["disclaimer"]
        )

    def test_print_report(self):
        result = analyze_compliance(self.findings)
        print_compliance_report(result)


if __name__ == "__main__":
    unittest.main()
