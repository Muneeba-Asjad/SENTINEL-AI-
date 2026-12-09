
"""
SENTINEL AI - Security Compliance Mapping Engine

Maps detected sensitive data categories to relevant compliance
control areas. This is an educational mapping, not a compliance audit
or certification.
"""

from datetime import datetime, timezone


COMPLIANCE_RULES = {
    "Password": {
        "GDPR": ["Article 32 - Security of Processing"],
        "PCI DSS": ["Requirement 8 - User Identification and Authentication"],
        "ISO 27001": ["Access Control", "Authentication Information"],
        "NIST CSF": ["PR.AA - Identity Management and Access Control"]
    },
    "API Key": {
        "GDPR": ["Article 32 - Security of Processing"],
        "PCI DSS": ["Requirement 8 - Authentication"],
        "ISO 27001": ["Access Control", "Secrets Management"],
        "NIST CSF": ["PR.AA - Identity Management and Access Control"]
    },
    "Credit Card": {
        "GDPR": ["Article 32 - Security of Processing"],
        "PCI DSS": [
            "Requirement 3 - Protect Stored Account Data",
            "Requirement 4 - Protect Data in Transit"
        ],
        "ISO 27001": ["Information Protection"],
        "NIST CSF": ["PR.DS - Data Security"]
    },
    "Bank Account": {
        "GDPR": ["Article 32 - Security of Processing"],
        "PCI DSS": ["Requirement 3 - Protect Stored Account Data"],
        "ISO 27001": ["Information Classification"],
        "NIST CSF": ["PR.DS - Data Security"]
    },
    "CNIC": {
        "GDPR": [
            "Article 5 - Data Minimisation",
            "Article 32 - Security of Processing"
        ],
        "PCI DSS": [],
        "ISO 27001": ["Information Classification", "Information Protection"],
        "NIST CSF": ["PR.DS - Data Security"]
    },
    "Email": {
        "GDPR": ["Article 5 - Data Minimisation", "Article 32 - Security"],
        "PCI DSS": [],
        "ISO 27001": ["Information Classification"],
        "NIST CSF": ["PR.DS - Data Security"]
    },
    "Phone Number": {
        "GDPR": ["Article 5 - Data Minimisation", "Article 32 - Security"],
        "PCI DSS": [],
        "ISO 27001": ["Information Classification"],
        "NIST CSF": ["PR.DS - Data Security"]
    },
    "Date of Birth": {
        "GDPR": ["Article 5 - Data Minimisation", "Article 32 - Security"],
        "PCI DSS": [],
        "ISO 27001": ["Information Classification"],
        "NIST CSF": ["PR.DS - Data Security"]
    },
    "IPv4 Address": {
        "GDPR": ["Article 32 - Security of Processing"],
        "PCI DSS": ["Requirement 1 - Network Security Controls"],
        "ISO 27001": ["Network Security"],
        "NIST CSF": ["PR.PS - Platform Security"]
    },
    "Confidential Data": {
        "GDPR": ["Article 5 - Data Minimisation", "Article 32 - Security"],
        "PCI DSS": ["Requirement 3 - Protect Stored Account Data"],
        "ISO 27001": ["Information Classification", "Information Protection"],
        "NIST CSF": ["PR.DS - Data Security"]
    }
}


FRAMEWORKS = [
    "GDPR",
    "PCI DSS",
    "ISO 27001",
    "NIST CSF"
]


def normalize_finding_type(finding):
    """Extract a finding category safely."""

    if not isinstance(finding, dict):
        return None

    value = finding.get("type") or finding.get("category")

    if not isinstance(value, str):
        return None

    return value.strip()


def map_finding_to_compliance(finding):
    """Map one finding to relevant compliance controls."""

    finding_type = normalize_finding_type(finding)

    if not finding_type:
        return None

    rules = COMPLIANCE_RULES.get(finding_type)

    if rules is None:
        return None

    mapping = {}

    for framework in FRAMEWORKS:
        mapping[framework] = list(rules.get(framework, []))

    return {
        "finding_type": finding_type,
        "framework_mappings": mapping,
        "mapped_frameworks": [
            framework
            for framework, controls in mapping.items()
            if controls
        ]
    }


def analyze_compliance(findings):
    """Generate a compliance mapping report for document findings."""

    if not isinstance(findings, list):
        raise ValueError("Findings must be a list.")

    mapped_findings = []
    unmapped_types = set()
    framework_summary = {
        framework: 0 for framework in FRAMEWORKS
    }

    for finding in findings:
        result = map_finding_to_compliance(finding)

        if result is None:
            finding_type = normalize_finding_type(finding)

            if finding_type:
                unmapped_types.add(finding_type)

            continue

        mapped_findings.append(result)

        for framework, controls in result["framework_mappings"].items():
            if controls:
                framework_summary[framework] += 1

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(findings),
        "mapped_findings": len(mapped_findings),
        "unmapped_types": sorted(unmapped_types),
        "framework_summary": framework_summary,
        "compliance_mappings": mapped_findings,
        "privacy_safe": True,
        "disclaimer": (
            "Control mapping is informational only. "
            "It does not establish legal compliance or certification."
        )
    }


def print_compliance_report(result):
    """Display compliance mapping results."""

    if not isinstance(result, dict):
        print("Invalid compliance report.")
        return

    print("\nSENTINEL AI - COMPLIANCE MAPPING REPORT")
    print("=" * 55)

    print("Total Findings:", result["total_findings"])
    print("Mapped Findings:", result["mapped_findings"])

    print("\nFRAMEWORK SUMMARY")

    for framework, count in result["framework_summary"].items():
        print(f"{framework}: {count} mapped findings")

    print("\nCOMPLIANCE CONTROLS")

    for item in result["compliance_mappings"]:
        print("\nFinding Type:", item["finding_type"])

        for framework, controls in item["framework_mappings"].items():
            if controls:
                print(f"  {framework}:")

                for control in controls:
                    print("   -", control)

    if result["unmapped_types"]:
        print("\nUnmapped Types:", ", ".join(result["unmapped_types"]))

    print("\nPrivacy Safe:", result["privacy_safe"])
    print("\nDisclaimer:", result["disclaimer"])


def main():
    sample_findings = [
        {"type": "Password"},
        {"type": "CNIC"},
        {"type": "Credit Card"},
        {"type": "Email"},
        {"type": "API Key"}
    ]

    result = analyze_compliance(sample_findings)
    print_compliance_report(result)


if __name__ == "__main__":
    main()
