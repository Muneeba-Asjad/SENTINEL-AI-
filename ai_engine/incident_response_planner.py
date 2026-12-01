
"""
SENTINEL AI - Automated Incident Response Planner

Creates severity-based response plans from correlated security incidents.
This is a rule-based planning engine, not an automated remediation tool.
"""

from datetime import datetime, timezone


RESPONSE_PLAYBOOKS = {
    "CRITICAL": {
        "priority": 1,
        "response_time": "Immediate",
        "actions": [
            "Escalate the incident to the security administrator immediately.",
            "Restrict access to the affected document or storage location.",
            "Rotate or revoke exposed credentials and API keys, if applicable.",
            "Preserve relevant logs and evidence for forensic investigation.",
            "Check for unauthorized access and related suspicious activity.",
            "Verify containment before restoring normal access."
        ]
    },
    "HIGH": {
        "priority": 2,
        "response_time": "Urgent",
        "actions": [
            "Notify the responsible security team.",
            "Restrict unnecessary access to the affected document.",
            "Review exposed identity and financial information.",
            "Reset affected credentials where applicable.",
            "Review access logs for suspicious activity.",
            "Document investigation findings."
        ]
    },
    "MEDIUM": {
        "priority": 3,
        "response_time": "Within 24 hours",
        "actions": [
            "Notify the document owner or security administrator.",
            "Review sharing permissions and access settings.",
            "Apply masking to sensitive information.",
            "Remove unnecessary copies of exposed information.",
            "Re-scan the document after corrective actions."
        ]
    },
    "LOW": {
        "priority": 4,
        "response_time": "Routine review",
        "actions": [
            "Review the identified information.",
            "Confirm that document access is appropriate.",
            "Apply recommended data-handling policies.",
            "Include the finding in the next security review."
        ]
    }
}


def normalize_severity(value):
    """Normalize incident severity."""
    if not isinstance(value, str):
        return "LOW"

    severity = value.strip().upper()

    if severity not in RESPONSE_PLAYBOOKS:
        return "LOW"

    return severity


def safe_text(value, default="Unknown"):
    """Return safe, non-empty text."""
    if not isinstance(value, str):
        return default

    value = value.strip()

    if not value:
        return default

    return value[:150]


def build_incident_response_plan(incident):
    """Generate a response plan for one incident."""

    if not isinstance(incident, dict):
        raise ValueError("Incident must be a dictionary.")

    severity = normalize_severity(
        incident.get("incident_level", incident.get("severity", "LOW"))
    )

    playbook = RESPONSE_PLAYBOOKS[severity]

    alert_types = incident.get("alert_types", [])

    if not isinstance(alert_types, list):
        alert_types = []

    safe_alert_types = sorted({
        safe_text(item)
        for item in alert_types
        if isinstance(item, str) and item.strip()
    })

    return {
        "incident_id": safe_text(
            incident.get("incident_id"), "Not provided"
        ),
        "document_name": safe_text(
            incident.get("document_name")
        ),
        "severity": severity,
        "priority": playbook["priority"],
        "response_time": playbook["response_time"],
        "related_alert_count": max(
            0, incident.get("related_alert_count", 0)
        ) if isinstance(incident.get("related_alert_count", 0), int) else 0,
        "alert_types": safe_alert_types,
        "response_actions": list(playbook["actions"]),
        "status": "Pending Review"
    }


def generate_incident_response_plans(correlation_result):
    """
    Generate response plans from incident_correlation.py output.
    """

    if not isinstance(correlation_result, dict):
        raise ValueError("Correlation result must be a dictionary.")

    incidents = correlation_result.get("incidents", [])

    if not isinstance(incidents, list):
        raise ValueError("Incidents must be provided as a list.")

    plans = []

    for incident in incidents:
        try:
            plans.append(build_incident_response_plan(incident))
        except (ValueError, TypeError):
            continue

    plans.sort(key=lambda item: item["priority"])

    for index, plan in enumerate(plans, start=1):
        plan["investigation_rank"] = index

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_incidents": len(plans),
        "critical_incidents": sum(
            1 for plan in plans if plan["severity"] == "CRITICAL"
        ),
        "high_incidents": sum(
            1 for plan in plans if plan["severity"] == "HIGH"
        ),
        "medium_incidents": sum(
            1 for plan in plans if plan["severity"] == "MEDIUM"
        ),
        "low_incidents": sum(
            1 for plan in plans if plan["severity"] == "LOW"
        ),
        "response_plans": plans,
        "privacy_safe": True,
        "automation_status": "Recommendations only; no automatic remediation"
    }


def print_response_plans(result):
    """Print response plans in a readable format."""

    if not isinstance(result, dict):
        print("Invalid response plan.")
        return

    print("\nSENTINEL AI - INCIDENT RESPONSE PLANNER")
    print("=" * 55)
    print("Total Incidents:", result.get("total_incidents", 0))
    print("Critical:", result.get("critical_incidents", 0))
    print("High:", result.get("high_incidents", 0))
    print("Medium:", result.get("medium_incidents", 0))
    print("Low:", result.get("low_incidents", 0))

    for plan in result.get("response_plans", []):
        print("\n" + "-" * 55)
        print("Investigation Rank:", plan["investigation_rank"])
        print("Incident ID:", plan["incident_id"])
        print("Document:", plan["document_name"])
        print("Severity:", plan["severity"])
        print("Response Time:", plan["response_time"])
        print("Related Alerts:", plan["related_alert_count"])

        print("\nRECOMMENDED RESPONSE ACTIONS:")

        for number, action in enumerate(
            plan["response_actions"], start=1
        ):
            print(f"{number}. {action}")

    print("\nAutomation:", result.get("automation_status"))


def main():
    """Run a demonstration."""

    sample_incidents = {
        "incidents": [
            {
                "incident_id": "INC-001",
                "document_name": "employee_records.pdf",
                "incident_level": "CRITICAL",
                "related_alert_count": 3,
                "alert_types": [
                    "Password Exposure",
                    "CNIC Exposure",
                    "Email Exposure"
                ]
            },
            {
                "incident_id": "INC-002",
                "document_name": "internal_report.docx",
                "incident_level": "HIGH",
                "related_alert_count": 2,
                "alert_types": [
                    "Financial Data Exposure",
                    "Identity Exposure"
                ]
            }
        ]
    }

    result = generate_incident_response_plans(sample_incidents)
    print_response_plans(result)


if __name__ == "__main__":
    main()
