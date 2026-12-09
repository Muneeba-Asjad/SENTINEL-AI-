
"""
SENTINEL AI - Incident Response Planner

Generates prioritized response actions for correlated security incidents.
This is a rule-based recommendation engine, not an automated response system.
"""

from datetime import datetime, timezone


RESPONSE_PLAYBOOKS = {
    "Critical": [
        {
            "step": 1,
            "action": "Contain the exposure",
            "description": "Restrict access to the affected document and prevent further sharing.",
            "priority": "Immediate"
        },
        {
            "step": 2,
            "action": "Secure compromised credentials",
            "description": "Rotate exposed passwords, API keys, and other credentials.",
            "priority": "Immediate"
        },
        {
            "step": 3,
            "action": "Protect financial and identity data",
            "description": "Notify the responsible security team and review exposed financial or identity records.",
            "priority": "Urgent"
        },
        {
            "step": 4,
            "action": "Investigate the exposure",
            "description": "Review access logs and identify possible unauthorized access.",
            "priority": "Urgent"
        },
        {
            "step": 5,
            "action": "Document incident resolution",
            "description": "Record containment actions, investigation findings, and recovery steps.",
            "priority": "High"
        }
    ],

    "High": [
        {
            "step": 1,
            "action": "Restrict document access",
            "description": "Limit access to authorized personnel.",
            "priority": "Immediate"
        },
        {
            "step": 2,
            "action": "Review sensitive information",
            "description": "Identify exposed credentials, financial information, and identity records.",
            "priority": "Urgent"
        },
        {
            "step": 3,
            "action": "Apply security controls",
            "description": "Mask sensitive information and rotate exposed credentials where applicable.",
            "priority": "High"
        },
        {
            "step": 4,
            "action": "Review audit records",
            "description": "Check available logs for suspicious access.",
            "priority": "High"
        }
    ],

    "Medium": [
        {
            "step": 1,
            "action": "Review affected document",
            "description": "Check the identified sensitive information.",
            "priority": "Normal"
        },
        {
            "step": 2,
            "action": "Apply data protection",
            "description": "Mask sensitive values and restrict unnecessary access.",
            "priority": "Normal"
        },
        {
            "step": 3,
            "action": "Verify security settings",
            "description": "Review document permissions and storage configuration.",
            "priority": "Normal"
        }
    ],

    "Low": [
        {
            "step": 1,
            "action": "Review security findings",
            "description": "Verify the detected information and its context.",
            "priority": "Low"
        },
        {
            "step": 2,
            "action": "Apply preventive measures",
            "description": "Follow recommended data handling and access control practices.",
            "priority": "Low"
        }
    ]
}


def normalize_severity(severity):
    """Normalize an incident severity value."""

    if not isinstance(severity, str):
        return "Low"

    severity = severity.strip().capitalize()

    if severity not in RESPONSE_PLAYBOOKS:
        return "Low"

    return severity


def safe_text(value, default="Unknown"):
    """Return safe, limited text without exposing raw sensitive values."""

    if not isinstance(value, str):
        return default

    value = value.strip()

    if not value:
        return default

    return value[:150]


def build_incident_response_plan(incident):
    """Generate a response plan for one correlated incident."""

    if not isinstance(incident, dict):
        raise ValueError("Incident must be a dictionary.")

    incident_id = safe_text(
        incident.get("incident_id"),
        "Unknown Incident"
    )

    document_name = safe_text(
        incident.get("document_name"),
        "Unknown Document"
    )

    severity = normalize_severity(
        incident.get("severity")
    )

    actions = [
        dict(action)
        for action in RESPONSE_PLAYBOOKS[severity]
    ]

    alert_types = incident.get("alert_types", [])

    if not isinstance(alert_types, list):
        alert_types = []

    safe_alert_types = sorted({
        safe_text(item)
        for item in alert_types
        if isinstance(item, str) and item.strip()
    })

    return {
        "incident_id": incident_id,
        "document_name": document_name,
        "severity": severity,
        "total_response_steps": len(actions),
        "response_status": "Pending Review",
        "alert_types": safe_alert_types,
        "response_actions": actions,
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "privacy_safe": True
    }


def generate_incident_response_plans(correlation_result):
    """Generate response plans for all correlated incidents."""

    if not isinstance(correlation_result, dict):
        raise ValueError("Correlation result must be a dictionary.")

    incidents = correlation_result.get("incidents")

    if not isinstance(incidents, list):
        raise ValueError("Invalid incidents list.")

    plans = []

    for incident in incidents:
        try:
            plans.append(
                build_incident_response_plan(incident)
            )
        except (ValueError, TypeError):
            continue

    return {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "total_incidents": len(incidents),
        "plans_generated": len(plans),
        "response_plans": plans,
        "privacy_safe": True
    }


def print_response_plans(result):
    """Display generated incident response plans."""

    if not isinstance(result, dict):
        print("Invalid response plan result.")
        return

    print("\nSENTINEL AI - INCIDENT RESPONSE PLANNER")
    print("=" * 55)

    print("Total Incidents:", result.get("total_incidents", 0))
    print("Plans Generated:", result.get("plans_generated", 0))

    for plan in result.get("response_plans", []):
        print("\nIncident ID:", plan["incident_id"])
        print("Document:", plan["document_name"])
        print("Severity:", plan["severity"])
        print("Status:", plan["response_status"])

        print("\nRESPONSE ACTIONS")

        for action in plan["response_actions"]:
            print(
                f'{action["step"]}. {action["action"]}'
            )
            print("   Priority:", action["priority"])
            print("   Details:", action["description"])

    print("\nPrivacy Safe:", result.get("privacy_safe", False))


def main():
    """Run a sample response planning demonstration."""

    sample_result = {
        "incidents": [
            {
                "incident_id": "INC-001",
                "document_name": "employee_records.pdf",
                "severity": "Critical",
                "alert_types": [
                    "Password Exposure",
                    "CNIC Exposure",
                    "Financial Data Exposure"
                ]
            },
            {
                "incident_id": "INC-002",
                "document_name": "internal_notes.txt",
                "severity": "Medium",
                "alert_types": ["Email Exposure"]
            }
        ]
    }

    result = generate_incident_response_plans(
        sample_result
    )

    print_response_plans(result)


if __name__ == "__main__":
    main()
