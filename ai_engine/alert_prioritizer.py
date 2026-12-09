
from datetime import datetime, timezone


PRIORITY_CONFIG = {
    "Critical": {
        "priority": 1,
        "label": "Immediate",
        "response_time": "Immediately"
    },
    "High": {
        "priority": 2,
        "label": "Urgent",
        "response_time": "Within 1 hour"
    },
    "Medium": {
        "priority": 3,
        "label": "Normal",
        "response_time": "Within 24 hours"
    },
    "Low": {
        "priority": 4,
        "label": "Low",
        "response_time": "Within 7 days"
    }
}


def prioritize_alerts(alerts):
    """
    Rank security alerts according to severity.

    Raw sensitive values are excluded from output.
    """

    if not isinstance(alerts, list):
        raise TypeError("Alerts must be a list.")

    prioritized = []

    for index, alert in enumerate(alerts):

        if not isinstance(alert, dict):
            continue

        severity = str(
            alert.get("severity", "Low")
        ).strip().title()

        config = PRIORITY_CONFIG.get(
            severity,
            {
                "priority": 5,
                "label": "Unclassified",
                "response_time": "Manual review required"
            }
        )

        safe_alert = {
            "alert_id": str(
                alert.get("alert_id", f"ALERT-{index + 1}")
            ),
            "alert_type": str(
                alert.get("alert_type", "Unknown")
            )[:200],
            "severity": severity,
            "document_name": str(
                alert.get("document_name", "Unknown")
            )[:200],
            "description": str(
                alert.get("description", "")
            )[:500],
            "recommendation": str(
                alert.get("recommendation", "")
            )[:500],
            "priority": config["priority"],
            "priority_label": config["label"],
            "recommended_response_time": config["response_time"]
        }

        prioritized.append(safe_alert)

    prioritized.sort(
        key=lambda item: (
            item["priority"],
            item["alert_type"].lower()
        )
    )

    for rank, alert in enumerate(prioritized, start=1):
        alert["investigation_rank"] = rank

    return {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "total_alerts": len(prioritized),
        "prioritized_alerts": prioritized,
        "priority_summary": {
            "immediate": sum(
                a["priority"] == 1 for a in prioritized
            ),
            "urgent": sum(
                a["priority"] == 2 for a in prioritized
            ),
            "normal": sum(
                a["priority"] == 3 for a in prioritized
            ),
            "low": sum(
                a["priority"] == 4 for a in prioritized
            ),
            "unclassified": sum(
                a["priority"] == 5 for a in prioritized
            )
        },
        "privacy_safe": True
    }


def print_prioritization_report(result):

    if not isinstance(result, dict):
        raise TypeError("Result must be a dictionary.")

    print("\nSENTINEL AI - ALERT PRIORITIZATION")
    print("=" * 45)

    print("Total Alerts:", result.get("total_alerts", 0))

    summary = result.get("priority_summary", {})

    print("\nPRIORITY SUMMARY")

    for level, count in summary.items():
        print(f"{level.title()}: {count}")

    print("\nINVESTIGATION QUEUE")

    for alert in result.get("prioritized_alerts", []):
        print("-" * 35)
        print("Rank:", alert["investigation_rank"])
        print("Type:", alert["alert_type"])
        print("Severity:", alert["severity"])
        print("Priority:", alert["priority_label"])
        print("Response:", alert["recommended_response_time"])
        print("Document:", alert["document_name"])

    print("\nPrivacy Safe:", result.get("privacy_safe", False))


if __name__ == "__main__":

    sample_alerts = [
        {
            "alert_type": "Email Exposure",
            "severity": "Medium",
            "document_name": "employee.txt"
        },
        {
            "alert_type": "Password Exposure",
            "severity": "Critical",
            "document_name": "credentials.txt",
            "value": "SecretPassword123"
        },
        {
            "alert_type": "CNIC Exposure",
            "severity": "High",
            "document_name": "records.pdf"
        },
        {
            "alert_type": "Internal Data",
            "severity": "Low",
            "document_name": "general.txt"
        }
    ]

    result = prioritize_alerts(sample_alerts)
    print_prioritization_report(result)
