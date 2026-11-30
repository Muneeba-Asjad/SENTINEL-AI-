
"""
SENTINEL AI - Intelligent Data Classification & DLP Policy Engine

Features:
- Automatic document sensitivity classification
- Data Loss Prevention (DLP) policy checks
- Sensitive data category analysis
- Security handling recommendations
- Privacy-safe output without original sensitive values

This is a rule-based classification engine.
"""

from collections import Counter


CLASSIFICATION_LEVELS = {
    "Public": 0,
    "Internal": 1,
    "Confidential": 2,
    "Restricted": 3
}


DATA_POLICIES = {
    "Password": {
        "level": "Restricted",
        "policy": "Credential Protection",
        "action": "Never share passwords in plain text. Rotate exposed passwords."
    },
    "API Key": {
        "level": "Restricted",
        "policy": "Secret Management",
        "action": "Revoke exposed API keys and store secrets in a secure vault."
    },
    "Credit Card": {
        "level": "Restricted",
        "policy": "Financial Data Protection",
        "action": "Mask card numbers and restrict document access."
    },
    "Bank Account": {
        "level": "Restricted",
        "policy": "Financial Data Protection",
        "action": "Protect account information and limit access."
    },
    "CNIC": {
        "level": "Confidential",
        "policy": "Identity Protection",
        "action": "Mask identity numbers before external sharing."
    },
    "Date of Birth": {
        "level": "Confidential",
        "policy": "Personal Data Protection",
        "action": "Avoid unnecessary disclosure of dates of birth."
    },
    "Email": {
        "level": "Internal",
        "policy": "Contact Information Protection",
        "action": "Share email addresses only with authorized recipients."
    },
    "Phone Number": {
        "level": "Internal",
        "policy": "Contact Information Protection",
        "action": "Mask phone numbers when full details are unnecessary."
    },
    "IPv4 Address": {
        "level": "Confidential",
        "policy": "Network Information Protection",
        "action": "Review network addresses before publishing documents."
    },
    "Confidential Data": {
        "level": "Confidential",
        "policy": "Confidential Information Protection",
        "action": "Restrict access and review the document before sharing."
    }
}


DEFAULT_POLICY = {
    "level": "Internal",
    "policy": "General Information Review",
    "action": "Review the information before external distribution."
}


def get_finding_policy(finding):
    """Return the policy associated with a finding."""

    finding_type = str(
        finding.get("type", "Unknown")
    ).strip()

    return DATA_POLICIES.get(
        finding_type,
        DEFAULT_POLICY
    )


def get_document_classification(findings):
    """
    Determine document sensitivity from its findings.

    The highest sensitivity level takes priority.
    """

    if not findings:
        return "Public"

    levels = [
        get_finding_policy(finding)["level"]
        for finding in findings
    ]

    return max(
        levels,
        key=lambda level: CLASSIFICATION_LEVELS[level]
    )


def generate_policy_violations(findings):
    """Generate privacy-safe DLP policy violation records."""

    violations = []

    for finding in findings:

        policy = get_finding_policy(finding)

        finding_type = str(
            finding.get("type", "Unknown")
        ).strip()

        violations.append({
            "data_type": finding_type,
            "classification": policy["level"],
            "policy": policy["policy"],
            "action_required": policy["action"]
        })

    return violations


def generate_handling_rules(classification):
    """Generate document handling requirements."""

    rules = {
        "Public": [
            "Normal sharing is permitted.",
            "Review content before publishing."
        ],
        "Internal": [
            "Share with authorized organization members.",
            "Avoid publishing internal contact information."
        ],
        "Confidential": [
            "Restrict access to approved users.",
            "Mask personal and network information before external sharing.",
            "Use secure storage and transmission."
        ],
        "Restricted": [
            "Do not share without explicit authorization.",
            "Mask credentials and financial information.",
            "Use strong access controls and encryption.",
            "Review access logs and rotate exposed credentials where applicable."
        ]
    }

    return rules.get(classification, rules["Internal"])


def classify_document_sensitivity(text, findings):
    """
    Classify a document and evaluate its DLP policies.

    Args:
        text: Original document text.
        findings: Findings returned by SENTINEL AI classifier.

    Returns:
        Privacy-safe classification and policy report.
    """

    if not isinstance(text, str):
        raise TypeError("Document text must be a string.")

    if not isinstance(findings, list):
        raise TypeError("Findings must be a list.")

    valid_findings = [
        finding
        for finding in findings
        if isinstance(finding, dict)
    ]

    classification = get_document_classification(
        valid_findings
    )

    violations = generate_policy_violations(
        valid_findings
    )

    type_summary = Counter(
        str(finding.get("type", "Unknown"))
        for finding in valid_findings
    )

    policy_summary = Counter(
        violation["policy"]
        for violation in violations
    )

    return {
        "status": "success",
        "document_classification": classification,
        "classification_score": (
            CLASSIFICATION_LEVELS[classification] * 100 / 3
        ),
        "document_length": len(text),
        "total_findings": len(valid_findings),
        "sensitive_data_summary": dict(type_summary),
        "total_policy_violations": len(violations),
        "policy_summary": dict(policy_summary),
        "policy_violations": violations,
        "handling_rules": generate_handling_rules(
            classification
        ),
        "privacy": {
            "original_sensitive_values_included": False
        }
    }


def print_classification_report(report):
    """Display the document classification report."""

    print("\nSENTINEL AI - DATA CLASSIFICATION REPORT")
    print("=" * 55)

    print(
        "Classification:",
        report["document_classification"]
    )

    print(
        "Classification Score:",
        round(report["classification_score"], 2)
    )

    print(
        "Total Findings:",
        report["total_findings"]
    )

    print(
        "Policy Violations:",
        report["total_policy_violations"]
    )

    print("\nSENSITIVE DATA SUMMARY")

    for data_type, count in report[
        "sensitive_data_summary"
    ].items():

        print(f"{data_type}: {count}")

    print("\nDLP POLICY VIOLATIONS")

    for index, violation in enumerate(
        report["policy_violations"],
        start=1
    ):

        print(f"\nPolicy #{index}")
        print("Data Type:", violation["data_type"])
        print("Classification:", violation["classification"])
        print("Policy:", violation["policy"])
        print("Required Action:", violation["action_required"])

    print("\nDOCUMENT HANDLING RULES")

    for rule in report["handling_rules"]:
        print("-", rule)


if __name__ == "__main__":

    from ai_engine.classifier import classify_text

    sample_text = """
    Employee Security Record

    CNIC: 35202-1234567-1
    Email: employee@example.com
    Password: MySecretPassword123
    Credit Card: 4111111111111111
    """

    findings = classify_text(sample_text)

    report = classify_document_sensitivity(
        sample_text,
        findings
    )


    print_classification_report(report)
