
"""
SENTINEL AI - Advanced Risk Assessment Engine

Features:
1. Weighted risk scoring (0-100)
2. Severity and confidence analysis
3. Duplicate exposure factor
4. Sensitive data category weighting
5. Risk levels and explainable factors
6. Security recommendations
"""

from collections import Counter


CATEGORY_WEIGHTS = {
    "Password": 1.50,
    "API Key": 1.50,
    "Credit Card": 1.45,
    "Bank Account": 1.40,
    "CNIC": 1.30,
    "Confidential Data": 1.35,
    "Email": 0.85,
    "Phone Number": 0.85,
    "Date of Birth": 0.90,
    "IPv4 Address": 0.70
}

SEVERITY_WEIGHTS = {
    "Critical": 1.50,
    "High": 1.25,
    "Medium": 1.00,
    "Low": 0.70
}


def clamp(value, minimum=0, maximum=100):
    return max(minimum, min(maximum, value))


def get_severity(score):
    if score >= 85:
        return "Critical"
    if score >= 65:
        return "High"
    if score >= 35:
        return "Medium"
    return "Low"


def get_confidence(finding):
    """Read confidence as a value between 0 and 1."""

    confidence = finding.get("confidence", 0.80)

    try:
        confidence = float(confidence)
    except (ValueError, TypeError):
        confidence = 0.80

    if confidence > 1:
        confidence /= 100

    return max(0.0, min(1.0, confidence))


def calculate_finding_score(finding):
    """Calculate an individual finding risk score."""

    finding_type = finding.get("type", "Unknown")
    base_score = finding.get("risk_score", 50)

    try:
        base_score = float(base_score)
    except (ValueError, TypeError):
        base_score = 50

    category_weight = CATEGORY_WEIGHTS.get(finding_type, 1.0)

    severity = finding.get("severity")

    if severity not in SEVERITY_WEIGHTS:
        severity = get_severity(base_score)

    severity_weight = SEVERITY_WEIGHTS[severity]
    confidence = get_confidence(finding)

    # Confidence reduces uncertainty, not the importance of a finding.
    adjusted_score = (
        base_score
        * category_weight
        * severity_weight
        * (0.70 + 0.30 * confidence)
    )

    return round(clamp(adjusted_score), 2)


def calculate_duplicate_exposure(findings):
    """Estimate exposure caused by repeated sensitive information."""

    counts = Counter(
        item.get("type", "Unknown")
        for item in findings
        if isinstance(item, dict)
    )

    duplicate_count = sum(
        count - 1 for count in counts.values() if count > 1
    )

    return {
        "duplicate_groups": sum(
            1 for count in counts.values() if count > 1
        ),
        "duplicate_occurrences": duplicate_count,
        "exposure_penalty": min(15, duplicate_count * 3)
    }


def calculate_advanced_risk(findings):
    """
    Generate an explainable document risk assessment.

    This is a heuristic security score, not a probability of breach.
    """

    if not isinstance(findings, (list, tuple)):
        raise TypeError("Findings must be a list or tuple.")

    valid_findings = [
        finding for finding in findings
        if isinstance(finding, dict)
    ]

    if not valid_findings:
        return {
            "risk_score": 0,
            "risk_level": "Low",
            "total_findings": 0,
            "average_finding_risk": 0,
            "highest_finding_risk": 0,
            "duplicate_exposure": calculate_duplicate_exposure([]),
            "category_breakdown": {},
            "risk_factors": ["No sensitive findings were supplied."],
            "recommendations": [
                "Continue following secure document handling practices."
            ]
        }

    individual_scores = [
        calculate_finding_score(finding)
        for finding in valid_findings
    ]

    average_score = sum(individual_scores) / len(individual_scores)
    highest_score = max(individual_scores)

    # Weighted combination of average and highest individual risk.
    combined_score = (
        average_score * 0.65
        + highest_score * 0.35
    )

    duplicate_exposure = calculate_duplicate_exposure(
        valid_findings
    )

    final_score = round(
        clamp(
            combined_score
            + duplicate_exposure["exposure_penalty"]
        ),
        2
    )

    category_counts = Counter(
        finding.get("type", "Unknown")
        for finding in valid_findings
    )

    risk_factors = []

    if highest_score >= 85:
        risk_factors.append(
            "At least one finding has a critical individual risk score."
        )

    if category_counts.get("Password", 0):
        risk_factors.append(
            "Document contains password-related information."
        )

    if category_counts.get("API Key", 0):
        risk_factors.append(
            "Document contains potentially exposed API credentials."
        )

    if category_counts.get("Credit Card", 0) or category_counts.get("Bank Account", 0):
        risk_factors.append(
            "Financial information was detected."
        )

    if category_counts.get("CNIC", 0):
        risk_factors.append(
            "Personal identity information was detected."
        )

    if duplicate_exposure["duplicate_occurrences"]:
        risk_factors.append(
            "Repeated sensitive information increases exposure."
        )

    if len(valid_findings) >= 5:
        risk_factors.append(
            "A high number of sensitive findings increases document exposure."
        )

    recommendations = []

    if category_counts.get("Password", 0) or category_counts.get("API Key", 0):
        recommendations.append(
            "Remove exposed credentials and rotate affected secrets."
        )

    if category_counts.get("Credit Card", 0) or category_counts.get("Bank Account", 0):
        recommendations.append(
            "Mask financial information and restrict document access."
        )

    if category_counts.get("CNIC", 0):
        recommendations.append(
            "Mask identity information before sharing the document."
        )

    if duplicate_exposure["duplicate_occurrences"]:
        recommendations.append(
            "Remove unnecessary repeated sensitive information."
        )

    if final_score >= 65:
        recommendations.append(
            "Restrict document access and review its storage permissions."
        )

    if not recommendations:
        recommendations.append(
            "Continue secure storage and periodic document reviews."
        )

    return {
        "risk_score": final_score,
        "risk_level": get_severity(final_score),
        "total_findings": len(valid_findings),
        "average_finding_risk": round(average_score, 2),
        "highest_finding_risk": round(highest_score, 2),
        "duplicate_exposure": duplicate_exposure,
        "category_breakdown": dict(category_counts),
        "risk_factors": risk_factors,
        "recommendations": recommendations
    }


if __name__ == "__main__":

    sample_findings = [
        {
            "type": "CNIC",
            "risk_score": 80,
            "confidence": 0.98
        },
        {
            "type": "Password",
            "risk_score": 90,
            "confidence": 0.95
        },
        {
            "type": "Email",
            "risk_score": 35,
            "confidence": 0.99
        },
        {
            "type": "CNIC",
            "risk_score": 80,
            "confidence": 0.98
        }
    ]

    report = calculate_advanced_risk(sample_findings)

    print("\nSENTINEL AI - ADVANCED RISK ASSESSMENT")
    print("=" * 45)

    for key, value in report.items():
        print(f"{key}: {value}")
