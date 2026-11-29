
"""
SENTINEL AI - Sensitive Data Exposure Correlation Engine

Features:
- Correlates sensitive findings by document line.
- Detects combinations of credentials and personal information.
- Detects financial and identity information exposure.
- Identifies high-density sensitive data locations.
- Generates explainable exposure alerts.
- Does not expose original sensitive values in alerts.
"""

from collections import Counter, defaultdict


CREDENTIAL_TYPES = {
    "Password",
    "API Key"
}

IDENTITY_TYPES = {
    "CNIC",
    "Date of Birth"
}

CONTACT_TYPES = {
    "Email",
    "Phone Number"
}

FINANCIAL_TYPES = {
    "Credit Card",
    "Bank Account"
}

HIGH_RISK_TYPES = (
    CREDENTIAL_TYPES
    | IDENTITY_TYPES
    | FINANCIAL_TYPES
)


def get_line_number(text, position):
    """Calculate the line number from a character position."""

    if not isinstance(position, int):
        return 1

    position = max(0, min(position, len(text)))

    return text.count("\n", 0, position) + 1


def normalize_type(finding):
    """Safely retrieve a finding's type."""

    return str(
        finding.get("type", "Unknown")
    ).strip()


def calculate_exposure_severity(score):
    """Convert exposure score into a severity level."""

    if score >= 85:
        return "Critical"

    if score >= 65:
        return "High"

    if score >= 35:
        return "Medium"

    return "Low"


def create_alert(
    alert_type,
    severity,
    score,
    line_number,
    detected_types,
    reason,
    recommendation
):
    """Create an alert without including sensitive values."""

    return {
        "alert_type": alert_type,
        "severity": severity,
        "score": round(score, 2),
        "line": line_number,
        "detected_types": sorted(set(detected_types)),
        "reason": reason,
        "recommendation": recommendation
    }


def analyze_line_exposure(line_number, findings):
    """Analyze sensitive findings appearing on the same line."""

    types = {
        normalize_type(finding)
        for finding in findings
    }

    alerts = []

    credentials = types & CREDENTIAL_TYPES
    identity = types & IDENTITY_TYPES
    contact = types & CONTACT_TYPES
    financial = types & FINANCIAL_TYPES

    # Credentials combined with personal identity information
    if credentials and (identity or contact):

        alerts.append(
            create_alert(
                "Credential and Identity Exposure",
                "Critical",
                95,
                line_number,
                credentials | identity | contact,
                "Credentials appear alongside personal identity or contact information.",
                "Separate credentials from personal information and secure both."
            )
        )

    # Financial information combined with identity information
    if financial and identity:

        alerts.append(
            create_alert(
                "Financial Identity Exposure",
                "Critical",
                95,
                line_number,
                financial | identity,
                "Financial information appears alongside identity information.",
                "Restrict access and mask financial and identity information."
            )
        )

    # Multiple credentials together
    if len(credentials) >= 2:

        alerts.append(
            create_alert(
                "Multiple Credential Exposure",
                "High",
                85,
                line_number,
                credentials,
                "Multiple credential types appear on the same line.",
                "Rotate exposed credentials and store secrets securely."
            )
        )

    # Multiple sensitive findings in one location
    if len(findings) >= 3:

        alerts.append(
            create_alert(
                "Sensitive Data Concentration",
                "High",
                80,
                line_number,
                types,
                "Three or more sensitive findings appear on the same line.",
                "Review this section and apply appropriate masking."
            )
        )

    # Financial and contact information together
    if financial and contact:

        alerts.append(
            create_alert(
                "Financial Contact Exposure",
                "High",
                75,
                line_number,
                financial | contact,
                "Financial information appears alongside contact details.",
                "Limit access to this information and mask unnecessary details."
            )
        )

    return alerts


def analyze_document_exposure(text, findings):
    """
    Correlate sensitive findings across a document.

    Args:
        text: Original document text.
        findings: List of findings from SENTINEL AI classifier.

    Returns:
        Dictionary containing exposure alerts and summary.
    """

    if not isinstance(text, str):
        raise TypeError("Document text must be a string.")

    if not isinstance(findings, list):
        raise TypeError("Findings must be provided as a list.")

    if not text.strip() or not findings:

        return {
            "status": "success",
            "total_alerts": 0,
            "overall_severity": "Low",
            "overall_score": 0,
            "alerts": [],
            "summary": "No sensitive data exposure correlations detected."
        }

    findings_by_line = defaultdict(list)

    valid_findings = []

    for finding in findings:

        if not isinstance(finding, dict):
            continue

        finding_type = normalize_type(finding)

        if finding_type == "Unknown":
            continue

        position = finding.get(
            "start",
            finding.get("position", 0)
        )

        line_number = get_line_number(text, position)

        findings_by_line[line_number].append(finding)
        valid_findings.append(finding)

    alerts = []

    # Analyze every line containing sensitive information
    for line_number, line_findings in findings_by_line.items():

        line_alerts = analyze_line_exposure(
            line_number,
            line_findings
        )

        alerts.extend(line_alerts)

    # Document-wide sensitive data concentration
    type_counts = Counter(
        normalize_type(finding)
        for finding in valid_findings
    )

    credential_count = sum(
        type_counts[item]
        for item in CREDENTIAL_TYPES
    )

    financial_count = sum(
        type_counts[item]
        for item in FINANCIAL_TYPES
    )

    identity_count = sum(
        type_counts[item]
        for item in IDENTITY_TYPES
    )

    # Credentials and financial data together
    if credential_count and financial_count:

        alerts.append(
            create_alert(
                "Document-Wide High Risk Combination",
                "Critical",
                95,
                0,
                CREDENTIAL_TYPES | FINANCIAL_TYPES,
                "The document contains both credentials and financial information.",
                "Secure the document, rotate exposed credentials and restrict access."
            )
        )

    # Multiple identity records
    if identity_count >= 3:

        alerts.append(
            create_alert(
                "Multiple Identity Records",
                "High",
                80,
                0,
                IDENTITY_TYPES,
                "The document contains multiple identity-related records.",
                "Restrict document access and protect identity information."
            )
        )

    # Remove duplicate alerts
    unique_alerts = []
    seen = set()

    for alert in alerts:

        key = (
            alert["alert_type"],
            alert["line"],
            tuple(alert["detected_types"])
        )

        if key not in seen:
            seen.add(key)
            unique_alerts.append(alert)

    # Calculate overall exposure score
    if unique_alerts:

        overall_score = max(
            alert["score"]
            for alert in unique_alerts
        )

    else:
        overall_score = 0

    overall_severity = calculate_exposure_severity(
        overall_score
    )

    severity_summary = Counter(
        alert["severity"]
        for alert in unique_alerts
    )

    return {
        "status": "success",
        "total_findings_analyzed": len(valid_findings),
        "total_alerts": len(unique_alerts),
        "overall_score": overall_score,
        "overall_severity": overall_severity,
        "severity_summary": dict(severity_summary),
        "alerts": unique_alerts,
        "summary": (
            "Potential sensitive data exposure correlations detected."
            if unique_alerts
            else "No sensitive data exposure correlations detected."
        )
    }


def print_exposure_report(result):
    """Print a readable exposure analysis report."""

    print("\nSENTINEL AI - EXPOSURE CORRELATION REPORT")
    print("=" * 55)

    print("Total Alerts:", result["total_alerts"])
    print("Exposure Score:", result["overall_score"])
    print("Overall Severity:", result["overall_severity"])

    for index, alert in enumerate(
        result["alerts"],
        start=1
    ):

        print(f"\nAlert #{index}")
        print("-" * 35)

        print("Type:", alert["alert_type"])
        print("Severity:", alert["severity"])
        print("Score:", alert["score"])
        print("Line:", alert["line"])
        print("Detected Types:", alert["detected_types"])
        print("Reason:", alert["reason"])
        print("Recommendation:", alert["recommendation"])

    print("\n" + result["summary"])


if __name__ == "__main__":

    from ai_engine.classifier import classify_text

    sample_text = """
    Employee Record:
    CNIC: 35202-1234567-1
    Email: employee@example.com
    Password: MySecretPassword123
    Credit Card: 4111111111111111
    """

    detected_findings = classify_text(sample_text)

    exposure_result = analyze_document_exposure(
        sample_text,
        detected_findings
    )

    print_exposure_report(exposure_result)
