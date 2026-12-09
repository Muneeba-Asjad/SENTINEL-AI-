
from collections import defaultdict
from datetime import datetime, timezone
import uuid


SEVERITY_SCORE = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1
}


def correlate_security_incidents(alerts):
    """
    Group security alerts by document and identify
    potentially related security incidents.

    Raw sensitive values are never included.
    """

    if not isinstance(alerts, list):
        raise TypeError("Alerts must be provided as a list.")

    grouped = defaultdict(list)

    for alert in alerts:

        if not isinstance(alert, dict):
            continue

        document = str(
            alert.get("document_name", "Unknown Document")
        ).strip()[:200]

        severity = str(
            alert.get("severity", "Low")
        ).strip().title()

        alert_type = str(
            alert.get("alert_type", "Unknown Alert")
        ).strip()[:200]

        if not alert_type:
            alert_type = "Unknown Alert"

        if not document:
            document = "Unknown Document"

        grouped[document].append({
            "alert_type": alert_type,
            "severity": severity,
            "severity_score": SEVERITY_SCORE.get(severity, 0),
            "recommendation": str(
                alert.get("recommendation", "")
            )[:500]
        })

    incidents = []

    for document, document_alerts in grouped.items():

        if len(document_alerts) < 2:
            continue

        highest_score = max(
            item["severity_score"]
            for item in document_alerts
        )

        if highest_score >= 4:
            incident_level = "Critical"
        elif highest_score >= 3:
            incident_level = "High"
        elif highest_score >= 2:
            incident_level = "Medium"
        else:
            incident_level = "Low"

        incidents.append({
            "incident_id": "INC-" + uuid.uuid4().hex[:10].upper(),
            "document_name": document,
            "incident_level": incident_level,
            "total_related_alerts": len(document_alerts),
            "alert_types": list(dict.fromkeys(
                item["alert_type"] for item in document_alerts
            )),
            "severity_breakdown": {
                level: sum(
                    item["severity"] == level
                    for item in document_alerts
                )
                for level in SEVERITY_SCORE
            },
            "recommendations": list(dict.fromkeys(
                item["recommendation"]
                for item in document_alerts
                if item["recommendation"]
            ))
        })

    incidents.sort(
        key=lambda item: (
            -SEVERITY_SCORE.get(item["incident_level"], 0),
            -item["total_related_alerts"]
        )
    )

    return {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "total_alerts_analyzed": sum(
            len(items) for items in grouped.values()
        ),
        "total_incidents": len(incidents),
        "incidents": incidents,
        "privacy_safe": True
    }


def print_incident_report(result):

    if not isinstance(result, dict):
        raise TypeError("Result must be a dictionary.")

    print("\nSENTINEL AI - INCIDENT CORRELATION")
    print("=" * 45)

    print("Alerts Analyzed:", result.get("total_alerts_analyzed", 0))
    print("Incidents Identified:", result.get("total_incidents", 0))

    for incident in result.get("incidents", []):

        print("\n" + "-" * 40)
        print("Incident ID:", incident["incident_id"])
        print("Document:", incident["document_name"])
        print("Incident Level:", incident["incident_level"])
        print("Related Alerts:", incident["total_related_alerts"])

        print("Alert Types:")
        for alert_type in incident["alert_types"]:
            print(" -", alert_type)

        print("Recommendations:")
        for recommendation in incident["recommendations"]:
            print(" -", recommendation)

    print("\nPrivacy Safe:", result.get("privacy_safe", False))


if __name__ == "__main__":

    sample_alerts = [
        {
            "alert_type": "Password Exposure",
            "severity": "Critical",
            "document_name": "employee_records.pdf",
            "value": "Secret123"
        },
        {
            "alert_type": "CNIC Exposure",
            "severity": "High",
            "document_name": "employee_records.pdf"
        },
        {
            "alert_type": "Email Exposure",
            "severity": "Medium",
            "document_name": "employee_records.pdf"
        },
        {
            "alert_type": "Internal Data",
            "severity": "Low",
            "document_name": "general.txt"
        }
    ]

    result = correlate_security_incidents(sample_alerts)
    print_incident_report(result)
