
from collections import Counter
from datetime import datetime, timezone


SEVERITY_LEVELS = ["Critical", "High", "Medium", "Low"]


def safe_text(value, default="Unknown"):
    if not isinstance(value, str):
        return default

    value = value.strip()
    return value[:200] if value else default


def build_alert_analytics(alerts):
    """
    Generate dashboard-ready analytics from security alerts.
    Raw sensitive values are never included.
    """

    if not isinstance(alerts, list):
        raise TypeError("Alerts must be provided as a list.")

    valid_alerts = [
        alert for alert in alerts
        if isinstance(alert, dict)
    ]

    severity_counts = Counter()
    alert_type_counts = Counter()
    document_counts = Counter()

    for alert in valid_alerts:
        severity = safe_text(
            alert.get("severity"), "Unknown"
        ).title()

        if severity in SEVERITY_LEVELS:
            severity_counts[severity] += 1

        alert_type = safe_text(
            alert.get("alert_type"),
            "Unspecified Alert"
        )

        document_name = safe_text(
            alert.get("document_name"),
            "Unknown Document"
        )

        alert_type_counts[alert_type] += 1
        document_counts[document_name] += 1

    total_alerts = len(valid_alerts)

    critical = severity_counts["Critical"]
    high = severity_counts["High"]
    medium = severity_counts["Medium"]
    low = severity_counts["Low"]

    if critical:
        security_status = "CRITICAL"
    elif high:
        security_status = "HIGH RISK"
    elif medium:
        security_status = "MODERATE"
    else:
        security_status = "LOW"

    most_common_type = (
        alert_type_counts.most_common(1)[0][0]
        if alert_type_counts else "None"
    )

    document_summary = [
        {
            "document_name": name,
            "alert_count": count
        }
        for name, count in document_counts.most_common()
    ]

    return {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "overview": {
            "total_alerts": total_alerts,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "unknown_severity": (
                total_alerts - critical - high - medium - low
            ),
            "security_status": security_status
        },

        "severity_distribution": {
            level: severity_counts[level]
            for level in SEVERITY_LEVELS
        },

        "most_common_alert_type": most_common_type,

        "alert_type_distribution": dict(
            alert_type_counts.most_common()
        ),

        "document_summary": document_summary,

        "privacy_safe": True
    }


def print_alert_analytics(analytics):
    if not isinstance(analytics, dict):
        raise TypeError("Analytics must be a dictionary.")

    overview = analytics.get("overview", {})

    print("\nSENTINEL AI - ALERT ANALYTICS")
    print("=" * 42)

    print("Total Alerts:", overview.get("total_alerts", 0))
    print("Security Status:", overview.get("security_status", "Unknown"))

    print("\nSEVERITY DISTRIBUTION")

    for level, count in analytics.get(
        "severity_distribution", {}
    ).items():
        print(f"{level}: {count}")

    print(
        "\nMost Common Alert:",
        analytics.get("most_common_alert_type", "None")
    )

    print("\nDOCUMENT-WISE ALERTS")

    for document in analytics.get("document_summary", []):
        print(
            f"{document['document_name']}: "
            f"{document['alert_count']} alerts"
        )

    print("\nPrivacy Safe:", analytics.get("privacy_safe", False))


if __name__ == "__main__":

    sample_alerts = [
        {
            "alert_type": "Password Exposure",
            "severity": "Critical",
            "document_name": "employee.txt",
            "value": "SecretPassword123"
        },
        {
            "alert_type": "CNIC Exposure",
            "severity": "High",
            "document_name": "employee.txt"
        },
        {
            "alert_type": "Password Exposure",
            "severity": "Critical",
            "document_name": "credentials.txt"
        },
        {
            "alert_type": "Email Exposure",
            "severity": "Medium",
            "document_name": "general.txt"
        }
    ]

    report = build_alert_analytics(sample_alerts)
    print_alert_analytics(report)
