
"""
SENTINEL AI - Compliance Gap Analyzer

Identifies security controls that require implementation or review.
This is an informational gap assessment, not a compliance certification.
"""

from datetime import datetime, timezone

from ai_engine.compliance_mapping import (
    analyze_compliance,
    FRAMEWORKS
)


CONTROL_RECOMMENDATIONS = {
    "GDPR": {
        "Article 32 - Security of Processing":
            "Review encryption, access controls and security measures.",
        "Article 5 - Data Minimisation":
            "Collect and retain only necessary personal information.",
        "Article 32 - Security":
            "Review technical and organizational data protection measures."
    },
    "PCI DSS": {
        "Requirement 3 - Protect Stored Account Data":
            "Protect stored payment account information.",
        "Requirement 4 - Protect Data in Transit":
            "Use secure encryption for data transmission.",
        "Requirement 8 - User Identification and Authentication":
            "Enforce unique user identification and strong authentication.",
        "Requirement 8 - Authentication":
            "Review authentication and credential management.",
        "Requirement 1 - Network Security Controls":
            "Review network security and firewall configurations."
    },
    "ISO 27001": {
        "Access Control":
            "Apply least-privilege access controls.",
        "Authentication Information":
            "Protect authentication information and credentials.",
        "Secrets Management":
            "Securely store and rotate application secrets.",
        "Information Protection":
            "Apply appropriate information protection measures.",
        "Information Classification":
            "Classify information according to sensitivity.",
        "Network Security":
            "Review network security controls."
    },
    "NIST CSF": {
        "PR.AA - Identity Management and Access Control":
            "Review identity management and access permissions.",
        "PR.DS - Data Security":
            "Apply data protection and information handling controls.",
        "PR.PS - Platform Security":
            "Review platform security configurations."
    }
}


def normalize_control_name(control):
    if not isinstance(control, str):
        return ""

    return control.strip()


def analyze_compliance_gaps(findings, implemented_controls=None):
    """
    Compare mapped controls with user-supplied implemented controls.

    Unspecified controls are marked Review Required, not automatically
    classified as failed or non-compliant.
    """

    if implemented_controls is None:
        implemented_controls = {}

    if not isinstance(implemented_controls, dict):
        raise ValueError(
            "Implemented controls must be a dictionary."
        )

    compliance_result = analyze_compliance(findings)

    control_status = {}
    gap_details = []

    for framework in FRAMEWORKS:
        framework_controls = set()

        for item in compliance_result["compliance_mappings"]:
            controls = item["framework_mappings"].get(
                framework, []
            )
            framework_controls.update(controls)

        control_status[framework] = {
            "total_controls": len(framework_controls),
            "implemented": 0,
            "missing": 0,
            "review_required": 0
        }

        supplied = implemented_controls.get(framework, {})

        if not isinstance(supplied, dict):
            supplied = {}

        for control in sorted(framework_controls):
            status = supplied.get(control, "Review Required")

            if not isinstance(status, str):
                status = "Review Required"

            status = status.strip().lower()

            if status in {"implemented", "complete"}:
                status = "Implemented"
                control_status[framework]["implemented"] += 1

            elif status in {"missing", "not implemented"}:
                status = "Missing"
                control_status[framework]["missing"] += 1

            else:
                status = "Review Required"
                control_status[framework]["review_required"] += 1

            recommendation = (
                CONTROL_RECOMMENDATIONS
                .get(framework, {})
                .get(
                    control,
                    "Review the relevant security control."
                )
            )

            gap_details.append({
                "framework": framework,
                "control": control,
                "status": status,
                "recommendation": recommendation
            })

    total_controls = len(gap_details)

    missing_count = sum(
        item["status"] == "Missing"
        for item in gap_details
    )

    review_count = sum(
        item["status"] == "Review Required"
        for item in gap_details
    )

    implemented_count = sum(
        item["status"] == "Implemented"
        for item in gap_details
    )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": compliance_result["total_findings"],
        "total_controls": total_controls,
        "implemented_controls": implemented_count,
        "missing_controls": missing_count,
        "review_required_controls": review_count,
        "framework_summary": control_status,
        "gap_details": gap_details,
        "unmapped_types": compliance_result["unmapped_types"],
        "privacy_safe": True,
        "disclaimer": (
            "Informational gap assessment only. "
            "It does not establish legal compliance or certification."
        )
    }


def print_compliance_gaps(result):
    """Print compliance gap assessment."""

    if not isinstance(result, dict):
        print("Invalid compliance gap report.")
        return

    print("\nSENTINEL AI - COMPLIANCE GAP ANALYSIS")
    print("=" * 55)

    print("Total Controls:", result["total_controls"])
    print("Implemented:", result["implemented_controls"])
    print("Missing:", result["missing_controls"])
    print("Review Required:", result["review_required_controls"])

    for framework, summary in result["framework_summary"].items():
        print(f"\n{framework}")
        print("  Total:", summary["total_controls"])
        print("  Implemented:", summary["implemented"])
        print("  Missing:", summary["missing"])
        print("  Review Required:", summary["review_required"])

    print("\nCONTROL DETAILS")

    for item in result["gap_details"]:
        print(f"\n{item['framework']} - {item['control']}")
        print("Status:", item["status"])
        print("Recommendation:", item["recommendation"])

    print("\nPrivacy Safe:", result["privacy_safe"])
    print("Disclaimer:", result["disclaimer"])


def main():
    findings = [
        {"type": "Password"},
        {"type": "Credit Card"},
        {"type": "CNIC"}
    ]

    implemented_controls = {
        "GDPR": {
            "Article 32 - Security of Processing": "Implemented"
        },
        "PCI DSS": {
            "Requirement 3 - Protect Stored Account Data": "Missing"
        }
    }

    result = analyze_compliance_gaps(
        findings,
        implemented_controls
    )

    print_compliance_gaps(result)


if __name__ == "__main__":
    main()
