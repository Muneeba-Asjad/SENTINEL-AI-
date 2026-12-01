
import unittest

from ai_engine.incident_response_planner import (
    normalize_severity,
    build_incident_response_plan,
    generate_incident_response_plans,
    print_response_plans
)


class TestIncidentResponsePlanner(unittest.TestCase):

    def setUp(self):
        self.incident = {
            "incident_id": "INC-001",
            "document_name": "employee_records.pdf",
            "severity": "Critical",
            "alert_types": [
                "Password Exposure",
                "CNIC Exposure"
            ]
        }

    def test_critical_severity(self):
        plan = build_incident_response_plan(self.incident)
        self.assertEqual(plan["severity"], "Critical")

    def test_critical_response_steps(self):
        plan = build_incident_response_plan(self.incident)
        self.assertEqual(plan["total_response_steps"], 5)

    def test_high_severity(self):
        incident = dict(self.incident, severity="High")
        plan = build_incident_response_plan(incident)
        self.assertEqual(plan["severity"], "High")

    def test_medium_severity(self):
        incident = dict(self.incident, severity="Medium")
        plan = build_incident_response_plan(incident)
        self.assertEqual(plan["severity"], "Medium")

    def test_low_severity(self):
        incident = dict(self.incident, severity="Low")
        plan = build_incident_response_plan(incident)
        self.assertEqual(plan["severity"], "Low")

    def test_unknown_severity_defaults_to_low(self):
        self.assertEqual(normalize_severity("Unknown"), "Low")

    def test_invalid_severity_defaults_to_low(self):
        self.assertEqual(normalize_severity(None), "Low")

    def test_incident_id(self):
        plan = build_incident_response_plan(self.incident)
        self.assertEqual(plan["incident_id"], "INC-001")

    def test_document_name(self):
        plan = build_incident_response_plan(self.incident)
        self.assertEqual(plan["document_name"], "employee_records.pdf")

    def test_response_status(self):
        plan = build_incident_response_plan(self.incident)
        self.assertEqual(plan["response_status"], "Pending Review")

    def test_multiple_incident_plans(self):
        result = generate_incident_response_plans({
            "incidents": [
                self.incident,
                dict(self.incident, incident_id="INC-002")
            ]
        })
        self.assertEqual(result["plans_generated"], 2)

    def test_empty_incidents(self):
        result = generate_incident_response_plans({
            "incidents": []
        })
        self.assertEqual(result["plans_generated"], 0)

    def test_invalid_incident(self):
        with self.assertRaises(ValueError):
            build_incident_response_plan("invalid")

    def test_invalid_correlation_result(self):
        with self.assertRaises(ValueError):
            generate_incident_response_plans([])

    def test_sensitive_values_not_exposed(self):
        incident = dict(self.incident)
        incident["value"] = "SECRET_PASSWORD_123"
        plan = build_incident_response_plan(incident)

        self.assertNotIn(
            "SECRET_PASSWORD_123",
            str(plan)
        )

    def test_privacy_flag(self):
        plan = build_incident_response_plan(self.incident)
        self.assertTrue(plan["privacy_safe"])

    def test_response_actions_have_priorities(self):
        plan = build_incident_response_plan(self.incident)

        for action in plan["response_actions"]:
            self.assertIn("priority", action)
            self.assertIn("action", action)

    def test_print_response_plans(self):
        result = generate_incident_response_plans({
            "incidents": [self.incident]
        })

        print_response_plans(result)


if __name__ == "__main__":
    unittest.main()
