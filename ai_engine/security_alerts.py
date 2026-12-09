
"""
SENTINEL AI - Security Alert Engine

Generates privacy-safe alerts from document security analysis.
"""

from datetime import datetime, timezone
from uuid import uuid4


ALERT_RULES = {
    "Critical": {
        "priority": 1,
        "action": "Immediate investigation required."
    },
    "High": {
        "priority": 2,
        "action": "Prompt security review required."
    },
    "Medium": {
        "priority": 3,
        "action": "Review and apply recommended safeguards."
    },
    "Low": {
        "priority": 4,
        "action": "Continue routine security monitoring."
    }
}


def normalize_score(value):
    """Validate and normalize risk score."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0

    if value != value or value in (float("inf"), float("-inf")):
        return 0.0

    return round(max(0.0, min(100.0, float(value))), 2)


def get_risk_level(score):
    """Determine risk level from score."""

    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def create_alert(
    alert_type,
    severity,
    document_name,
    description,
    recommendation
):
    """Create a structured security alert."""

    rule = ALERT_RULES[severity]

    return {
        "alert_id": uuid4().hex[:12],
        "alert_type": alert_type,
        "severity": severity,
        "priority": rule["priority"],
        "document_name": str(document_name)[:120],
        "description": description,
        "recommendation": recommendation,
        "action_required": rule["action"],
        "created_at": datetime.now(timezone.utc).isoformat()
    }


def generate_security_alerts(analysis):
    """
    Generate alerts from an analysis dictionary.

    Expected keys:
      risk_score: numeric document risk
      findings: list of detected findings
      document_name: optional filename
    """

    if not isinstance(analysis, dict):
        raise TypeError("Analysis must be a dictionary.")

    score = normalize_score(analysis.get("risk_score", 0))
    level = get_risk_level(score)

    findings = analysis.get("findings", [])

    if not isinstance(findings, list):
        raise TypeError("Findings must be a list.")

    document_name = analysis.get("document_name", "Unknown document")
    alerts = []

    # Document-level risk alert
    if level in ("Critical", "High"):
        alerts.append(
            create_alert(
                "Document Risk",
                level,
                document_name,
                f"Document has a {level.lower()} risk score of {score}.",
                "Investigate the document and restrict unnecessary access."
            )
        )

    # Finding-level alerts
    seen_types = set()

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        finding_type = str(
            finding.get("type", "Sensitive Data")
        )[:80]

        severity = str(
            finding.get("severity", "")
        ).title()

        if severity not in ALERT_RULES:
            severity = "Medium"

        if severity in ("Critical", "High"):
            alert_key = (finding_type, severity)

            if alert_key in seen_types:
                continue

            seen_types.add(alert_key)

            alerts.append(
                create_alert(
                    "Sensitive Data Detection",
                    severity,
                    document_name,
                    f"{finding_type} detected in the document.",
                    "Mask the detected information and review access permissions."
                )
            )

    alerts.sort(key=lambda item: item["priority"])

    return {
        "status": "success",
        "document_risk_score": score,
        "document_risk_level": level,
        "total_alerts": len(alerts),
        "critical_alerts": sum(
            item["severity"] == "Critical" for item in alerts
        ),
        "high_alerts": sum(
            item["severity"] == "High" for item in alerts
        ),
        "alerts": alerts,
        "privacy_safe": True
    }


def print_alert_report(result):
    """Print generated security alerts."""

    print("\nSENTINEL AI - SECURITY ALERT REPORT")
    print("=" * 45)
    print(f"Risk Score: {result['document_risk_score']}")
    print(f"Risk Level: {result['document_risk_level']}")
    print(f"Total Alerts: {result['total_alerts']}")
    print(f"Critical Alerts: {result['critical_alerts']}")
    print(f"High Alerts: {result['high_alerts']}")

    for index, alert in enumerate(result["alerts"], start=1):
        print(f"\nAlert {index}")
        print(f"Type: {alert['alert_type']}")
        print(f"Severity: {alert['severity']}")
        print(f"Description: {alert['description']}")
        print(f"Recommendation: {alert['recommendation']}")


if __name__ == "__main__":
    sample_analysis = {
        "document_name": "employee_records.txt",
        "risk_score": 95,
        "findings": [
            {"type": "CNIC", "severity": "Critical"},
            {"type": "Password", "severity": "Critical"},
            {"type": "Email", "severity": "Medium"}
        ]
    }

    report = generate_security_alerts(sample_analysis)
    print_alert_report(report)
