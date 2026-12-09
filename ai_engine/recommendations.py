
"""
SENTINEL AI - Risk-Based Smart Recommendations

Features:
- Risk-based recommendation generation
- Automatic priority assignment
- Sensitive data specific actions
- Security recommendations
- Duplicate recommendation removal
- Document-level action plan
"""

from typing import Any, Dict, List


# ============================================================
# 1. RECOMMENDATION DATABASE
# ============================================================

RECOMMENDATION_DATABASE = {
    "Password": [
        {
            "action": "Change the exposed password immediately.",
            "priority": "Critical",
            "category": "Credential Security",
        },
        {
            "action": "Enable multi-factor authentication.",
            "priority": "High",
            "category": "Account Protection",
        },
        {
            "action": "Use a password manager to store credentials securely.",
            "priority": "Medium",
            "category": "Password Management",
        },
    ],

    "API Key": [
        {
            "action": "Revoke the exposed API key immediately.",
            "priority": "Critical",
            "category": "Secret Management",
        },
        {
            "action": "Generate a new API key and update the application.",
            "priority": "Critical",
            "category": "Secret Rotation",
        },
        {
            "action": "Store API keys in environment variables or a secrets manager.",
            "priority": "High",
            "category": "Secure Configuration",
        },
    ],

    "CNIC": [
        {
            "action": "Mask the CNIC before sharing the document.",
            "priority": "High",
            "category": "Data Masking",
        },
        {
            "action": "Restrict access to authorized users.",
            "priority": "High",
            "category": "Access Control",
        },
        {
            "action": "Avoid storing unnecessary identity information.",
            "priority": "Medium",
            "category": "Data Minimization",
        },
    ],

    "Credit Card": [
        {
            "action": "Mask the credit card number in the document.",
            "priority": "Critical",
            "category": "Financial Protection",
        },
        {
            "action": "Restrict access to payment information.",
            "priority": "High",
            "category": "Access Control",
        },
        {
            "action": "Contact the card issuer if actual card details were exposed.",
            "priority": "Critical",
            "category": "Incident Response",
        },
    ],

    "Bank Account": [
        {
            "action": "Mask bank account details before sharing.",
            "priority": "High",
            "category": "Financial Protection",
        },
        {
            "action": "Share financial information only through secure channels.",
            "priority": "High",
            "category": "Secure Communication",
        },
        {
            "action": "Restrict access to financial records.",
            "priority": "Medium",
            "category": "Access Control",
        },
    ],

    "Email": [
        {
            "action": "Mask email addresses in publicly shared documents.",
            "priority": "Medium",
            "category": "Privacy Protection",
        },
        {
            "action": "Avoid publishing unnecessary email lists.",
            "priority": "Low",
            "category": "Data Minimization",
        },
    ],

    "Phone Number": [
        {
            "action": "Mask phone numbers before external sharing.",
            "priority": "High",
            "category": "Privacy Protection",
        },
        {
            "action": "Restrict access to personal contact information.",
            "priority": "Medium",
            "category": "Access Control",
        },
    ],

    "Date of Birth": [
        {
            "action": "Mask dates of birth in shared documents.",
            "priority": "High",
            "category": "Identity Protection",
        },
        {
            "action": "Remove unnecessary personal dates from documents.",
            "priority": "Medium",
            "category": "Data Minimization",
        },
    ],

    "IPv4 Address": [
        {
            "action": "Review whether the detected IP address reveals internal infrastructure.",
            "priority": "High",
            "category": "Network Security",
        },
        {
            "action": "Avoid publishing internal network addresses.",
            "priority": "Medium",
            "category": "Network Privacy",
        },
        {
            "action": "Review firewall and network access rules where appropriate.",
            "priority": "Medium",
            "category": "Network Protection",
        },
    ],

    "Confidential Data": [
        {
            "action": "Restrict document access to authorized personnel.",
            "priority": "High",
            "category": "Access Control",
        },
        {
            "action": "Mask confidential sections before external sharing.",
            "priority": "High",
            "category": "Data Protection",
        },
        {
            "action": "Store confidential documents using secure storage.",
            "priority": "Medium",
            "category": "Secure Storage",
        },
    ],
}


# ============================================================
# 2. PRIORITY CONFIGURATION
# ============================================================

PRIORITY_ORDER = {
    "Critical": 1,
    "High": 2,
    "Medium": 3,
    "Low": 4,
}

SEVERITY_PRIORITY = {
    "Critical": "Critical",
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
}


# ============================================================
# 3. HELPER FUNCTIONS
# ============================================================

def normalize_score(value: Any) -> int:
    """Safely convert a risk score to an integer from 0 to 100."""

    try:
        return max(0, min(100, round(float(value))))
    except (TypeError, ValueError):
        return 0


def determine_priority(risk_score: int) -> str:
    """Assign priority using the finding's risk score."""

    if risk_score >= 90:
        return "Critical"

    if risk_score >= 70:
        return "High"

    if risk_score >= 40:
        return "Medium"

    return "Low"


def get_finding_severity(finding: Dict[str, Any]) -> str:
    """Get severity from classifier output or calculate it."""

    supplied_level = finding.get("risk_level")

    if supplied_level in SEVERITY_PRIORITY:
        return supplied_level

    return determine_priority(
        normalize_score(finding.get("risk_score", 0))
    )


# ============================================================
# 4. GENERATE RECOMMENDATIONS FOR ONE FINDING
# ============================================================

def generate_finding_recommendations(
    finding: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """
    Generate recommendations for an individual finding.

    The finding should come from classifier.calculate_risk().
    """

    if not isinstance(finding, dict):
        return []

    data_type = finding.get("type", "Unknown")
    risk_score = normalize_score(finding.get("risk_score", 0))

    severity = get_finding_severity(finding)

    database_actions = RECOMMENDATION_DATABASE.get(
        data_type,
        [
            {
                "action": "Review the detected sensitive information.",
                "priority": "Medium",
                "category": "Security Review",
            },
            {
                "action": "Mask sensitive values before sharing.",
                "priority": "Medium",
                "category": "Data Protection",
            },
        ],
    )

    recommendations = []

    for item in database_actions:

        original_priority = item["priority"]

        # A Critical or High finding increases the urgency
        # of non-critical actions, but does not downgrade
        # already critical recommendations.
        if severity == "Critical":
            priority = (
                "Critical"
                if original_priority in ("Critical", "High")
                else "High"
            )

        elif severity == "High":
            priority = (
                "High"
                if original_priority in ("Medium", "Low")
                else original_priority
            )

        elif severity == "Medium":
            priority = original_priority

        else:
            priority = (
                "Low"
                if original_priority == "Medium"
                else original_priority
            )

        recommendations.append({
            "data_type": data_type,
            "risk_score": risk_score,
            "risk_level": severity,
            "action": item["action"],
            "priority": priority,
            "category": item["category"],
        })

    return recommendations


# ============================================================
# 5. REMOVE DUPLICATE RECOMMENDATIONS
# ============================================================

def remove_duplicate_recommendations(
    recommendations: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Remove repeated actions without losing their highest priority."""

    unique = {}

    for recommendation in recommendations:

        action = recommendation.get("action", "").strip()

        if not action:
            continue

        key = action.lower()

        if key not in unique:
            unique[key] = recommendation

        else:
            existing = unique[key]

            current_rank = PRIORITY_ORDER.get(
                recommendation.get("priority"), 99
            )

            existing_rank = PRIORITY_ORDER.get(
                existing.get("priority"), 99
            )

            if current_rank < existing_rank:
                unique[key] = recommendation

    return list(unique.values())


# ============================================================
# 6. GENERATE DOCUMENT-LEVEL RECOMMENDATIONS
# ============================================================

def generate_document_recommendations(
    findings: List[Dict[str, Any]],
    document_risk: Any = None,
) -> Dict[str, Any]:
    """
    Generate a prioritized action plan for the complete document.

    Args:
        findings: List of classifier risk results.
        document_risk: Optional document risk dictionary or score.

    Returns:
        Prioritized recommendations and summary statistics.
    """

    if not isinstance(findings, list):
        raise TypeError("findings must be a list.")

    all_recommendations = []

    for finding in findings:
        all_recommendations.extend(
            generate_finding_recommendations(finding)
        )

    recommendations = remove_duplicate_recommendations(
        all_recommendations
    )

    # Sort recommendations from Critical to Low.
    recommendations.sort(
        key=lambda item: (
            PRIORITY_ORDER.get(item["priority"], 99),
            -item["risk_score"],
        )
    )

    # Document risk information.
    if isinstance(document_risk, dict):
        document_score = normalize_score(
            document_risk.get("risk_score", 0)
        )
        document_level = document_risk.get(
            "risk_level",
            determine_priority(document_score),
        )

    elif document_risk is not None:
        document_score = normalize_score(document_risk)
        document_level = determine_priority(document_score)

    else:
        scores = [
            normalize_score(item.get("risk_score", 0))
            for item in findings
        ]

        document_score = max(scores) if scores else 0
        document_level = determine_priority(document_score)

    priority_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
    }

    for item in recommendations:
        priority_counts[item["priority"]] += 1

    if document_level == "Critical":
        overall_message = (
            "Immediate security action is required. "
            "Prioritize critical findings first."
        )
    elif document_level == "High":
        overall_message = (
            "Important security risks were detected. "
            "Apply high-priority recommendations promptly."
        )
    elif document_level == "Medium":
        overall_message = (
            "Review the detected information and apply "
            "the recommended protection measures."
        )
    else:
        overall_message = (
            "No major risk was identified. Continue routine "
            "security and privacy practices."
        )

    return {
        "document_risk_score": document_score,
        "document_risk_level": document_level,
        "overall_message": overall_message,
        "total_findings": len(findings),
        "total_recommendations": len(recommendations),
        "priority_counts": priority_counts,
        "recommendations": recommendations,
    }


# ============================================================
# 7. HUMAN-READABLE ACTION PLAN
# ============================================================

def generate_action_plan(
    findings: List[Dict[str, Any]],
    document_risk: Any = None,
) -> str:
    """Generate a readable prioritized security action plan."""

    result = generate_document_recommendations(
        findings,
        document_risk,
    )

    lines = [
        "SENTINEL AI - SMART SECURITY ACTION PLAN",
        "=" * 55,
        f"Document Risk: {result['document_risk_score']}/100",
        f"Risk Level: {result['document_risk_level']}",
        f"Total Findings: {result['total_findings']}",
        f"Total Recommendations: {result['total_recommendations']}",
        "",
        "OVERALL ASSESSMENT",
        "-" * 55,
        result["overall_message"],
        "",
        "PRIORITY DISTRIBUTION",
        "-" * 55,
    ]

    for priority, count in result["priority_counts"].items():
        lines.append(f"{priority}: {count}")

    lines.extend([
        "",
        "RECOMMENDED SECURITY ACTIONS",
        "-" * 55,
    ])

    if not result["recommendations"]:
        lines.append("No recommendations are required.")

    for index, item in enumerate(
        result["recommendations"], start=1
    ):
        lines.extend([
            f"{index}. [{item['priority']}] {item['action']}",
            f"   Data Type: {item['data_type']}",
            f"   Risk Score: {item['risk_score']}/100",
            f"   Category: {item['category']}",
            "",
        ])

    return "\n".join(lines)


# ============================================================
# 8. TESTING
# ============================================================

if __name__ == "__main__":

    sample_findings = [
        {
            "type": "CNIC",
            "category": "Personal Identifiable Information",
            "value": "35202-1234567-1",
            "risk_score": 90,
            "risk_level": "Critical",
            "confidence": 0.99,
        },
        {
            "type": "Password",
            "category": "Credentials and Secrets",
            "value": "MySecret123",
            "risk_score": 100,
            "risk_level": "Critical",
            "confidence": 0.95,
        },
        {
            "type": "Email",
            "category": "Contact Information",
            "value": "test@gmail.com",
            "risk_score": 45,
            "risk_level": "Medium",
            "confidence": 0.99,
        },
        {
            "type": "API Key",
            "category": "Credentials and Secrets",
            "value": "demo_api_key_123456789",
            "risk_score": 100,
            "risk_level": "Critical",
            "confidence": 0.96,
        },
    ]

    print(
        generate_action_plan(
            sample_findings,
            document_risk={
                "risk_score": 100,
                "risk_level": "Critical",
            },
        )
    )
