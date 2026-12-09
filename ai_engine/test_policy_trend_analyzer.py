
import unittest

from ai_engine.policy_trend_analyzer import (
    safe_number,
    validate_history,
    calculate_percentage_change,
    analyze_policy_trends,
    print_policy_trends
)


class TestPolicyTrendAnalyzer(unittest.TestCase):

    def setUp(self):
        self.records = [
            {
                "total_findings": 10,
                "total_violations": 8,
                "policies_triggered": 4,
                "policy_status": "VIOLATIONS FOUND",
                "highest_severity": "Critical"
            },
            {
                "total_findings": 7,
                "total_violations": 4,
                "policies_triggered": 2,
                "policy_status": "VIOLATIONS FOUND",
                "highest_severity": "High"
            },
            {
                "total_findings": 5,
                "total_violations": 2,
                "policies_triggered": 1,
                "policy_status": "VIOLATIONS FOUND",
                "highest_severity": "Medium"
            }
        ]

    def test_safe_number(self):
        self.assertEqual(safe_number(10), 10)
        self.assertEqual(safe_number(-5), 0)
        self.assertEqual(safe_number("invalid"), 0)

    def test_validate_history(self):
        result = validate_history(self.records)
        self.assertEqual(len(result), 3)

    def test_invalid_history(self):
        with self.assertRaises(ValueError):
            validate_history("invalid")

    def test_invalid_records_are_skipped(self):
        result = validate_history([
            self.records[0],
            "invalid",
            self.records[1]
        ])

        self.assertEqual(len(result), 2)

    def test_percentage_change_increase(self):
        result = calculate_percentage_change(10, 15)
        self.assertEqual(result, 50.0)

    def test_percentage_change_decrease(self):
        result = calculate_percentage_change(10, 5)
        self.assertEqual(result, -50.0)

    def test_percentage_change_zero(self):
        self.assertEqual(
            calculate_percentage_change(0, 0),
            0.0
        )

        self.assertEqual(
            calculate_percentage_change(0, 5),
            100.0
        )

    def test_improving_trend(self):
        result = analyze_policy_trends(self.records)

        self.assertEqual(
            result["summary"]["overall_trend"],
            "IMPROVING"
        )

    def test_worsening_trend(self):
        records = [
            {"total_violations": 2},
            {"total_violations": 6}
        ]

        result = analyze_policy_trends(records)

        self.assertEqual(
            result["summary"]["overall_trend"],
            "WORSENING"
        )

    def test_stable_trend(self):
        records = [
            {"total_violations": 4},
            {"total_violations": 4}
        ]

        result = analyze_policy_trends(records)

        self.assertEqual(
            result["summary"]["overall_trend"],
            "STABLE"
        )

    def test_empty_history(self):
        result = analyze_policy_trends([])

        self.assertEqual(
            result["status"],
            "insufficient_data"
        )

        self.assertTrue(result["privacy_safe"])

    def test_single_record(self):
        result = analyze_policy_trends([
            self.records[0]
        ])

        self.assertEqual(
            result["summary"]["overall_trend"],
            "INSUFFICIENT DATA"
        )

    def test_average_violations(self):
        result = analyze_policy_trends(self.records)

        self.assertAlmostEqual(
            result["summary"]["average_violations"],
            14 / 3,
            places=2
        )

    def test_average_findings(self):
        result = analyze_policy_trends(self.records)

        self.assertAlmostEqual(
            result["summary"]["average_findings"],
            22 / 3,
            places=2
        )

    def test_latest_violations(self):
        result = analyze_policy_trends(self.records)

        self.assertEqual(
            result["summary"]["latest_violations"],
            2
        )

    def test_severity_distribution(self):
        result = analyze_policy_trends(self.records)

        self.assertEqual(
            result["severity_distribution"]["Critical"],
            1
        )

    def test_privacy_safe(self):
        result = analyze_policy_trends(self.records)

        self.assertTrue(result["privacy_safe"])

    def test_print_report(self):
        result = analyze_policy_trends(self.records)
        print_policy_trends(result)


if __name__ == "__main__":
    unittest.main()
