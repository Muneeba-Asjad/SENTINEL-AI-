
import unittest

from ai_engine.compliance_gap_analyzer import (
    analyze_compliance_gaps,
    print_compliance_gaps
)


class TestComplianceGapAnalyzer(unittest.TestCase):

    def setUp(self):
        self.findings = [
            {"type": "Password"},
            {"type": "Credit Card"},
            {"type": "CNIC"}
        ]

    def test_total_findings(self):
        result = analyze_compliance_gaps(self.findings)
        self.assertEqual(result["total_findings"], 3)

    def test_controls_are_generated(self):
        result = analyze_compliance_gaps(self.findings)
        self.assertGreater(result["total_controls"], 0)

    def test_unprovided_controls_need_review(self):
        result = analyze_compliance_gaps(self.findings)

        self.assertEqual(
            result["review_required_controls"],
            result["total_controls"]
        )

    def test_implemented_controls(self):
        controls = {
            "GDPR": {
                "Article 32 - Security of Processing": "Implemented"
            }
        }

        result = analyze_compliance_gaps(
            self.findings,
            controls
        )

        self.assertGreaterEqual(
            result["implemented_controls"], 1
        )

    def test_missing_controls(self):
        controls = {
            "PCI DSS": {
                "Requirement 3 - Protect Stored Account Data": "Missing"
            }
        }

        result = analyze_compliance_gaps(
            self.findings,
            controls
        )

        self.assertGreaterEqual(
            result["missing_controls"], 1
        )

    def test_complete_status(self):
        controls = {
            "GDPR": {
                "Article 32 - Security of Processing": "Complete"
            }
        }

        result = analyze_compliance_gaps(
            self.findings,
            controls
        )

        self.assertGreaterEqual(
            result["implemented_controls"], 1
        )

    def test_invalid_controls_input(self):
        with self.assertRaises(ValueError):
            analyze_compliance_gaps(
                self.findings,
                ["invalid"]
            )

    def test_invalid_findings_input(self):
        with self.assertRaises(ValueError):
            analyze_compliance_gaps("invalid")

    def test_empty_findings(self):
        result = analyze_compliance_gaps([])

        self.assertEqual(result["total_findings"], 0)
        self.assertEqual(result["total_controls"], 0)

    def test_unknown_finding_type(self):
        result = analyze_compliance_gaps([
            {"type": "Unknown Information"}
        ])

        self.assertEqual(result["total_controls"], 0)
        self.assertIn(
            "Unknown Information",
            result["unmapped_types"]
        )

    def test_privacy(self):
        result = analyze_compliance_gaps([
            {
                "type": "Password",
                "value": "SECRET_PASSWORD_123"
            }
        ])

        self.assertNotIn(
            "SECRET_PASSWORD_123",
            str(result)
        )
        self.assertTrue(result["privacy_safe"])

    def test_status_counts(self):
        controls = {
            "GDPR": {
                "Article 32 - Security of Processing": "Implemented"
            },
            "PCI DSS": {
                "Requirement 3 - Protect Stored Account Data": "Missing"
            }
        }

        result = analyze_compliance_gaps(
            self.findings,
            controls
        )

        total = (
            result["implemented_controls"]
            + result["missing_controls"]
            + result["review_required_controls"]
        )

        self.assertEqual(total, result["total_controls"])

    def test_print_report(self):
        result = analyze_compliance_gaps(self.findings)
        print_compliance_gaps(result)

    def test_disclaimer(self):
        result = analyze_compliance_gaps(self.findings)

        self.assertIn(
            "does not establish legal compliance",
            result["disclaimer"]
        )


if __name__ == "__main__":
    unittest.main()
