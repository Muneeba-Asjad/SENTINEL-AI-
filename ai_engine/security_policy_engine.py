
"""
SENTINEL AI - Security Policy Enforcement Engine

Validates document findings against configurable security policies.
Rule-based policy evaluation; not a legal compliance certification.
"""

from datetime import datetime, timezone


DEFAULT_POLICIES = {
    "require_sensitive_data_masking": {
        "enabled": True,
        "description": "Sensitive information must be masked."
    },
    "block_critical_findings": {
        "enabled": True,
        "description": "Documents containing critical findings require restricted handling."
    },
    "restrict_credentials": {
        "enabled": True,
        "categories": ["Password", "API Key"],
        "description": "Credentials must receive restricted handling."
    },
    "restrict_financial_data": {
        "enabled": True,
        "categories": ["Credit Card", "Bank Account"],
        "description": "Financial information must receive restricted handling."
    },
    "maximum_findings": {
        "enabled": True,
        "limit": 10,
        "description": "Documents should not exceed the configured finding limit."
    }
}


CRITICAL_CATEGORIES = {
    "Password",
    "API Key",
    "Credit Card",
    "Bank Account"
}


def safe_text(value, default="Unknown"):
    if not isinstance(value, str):
        return default

    value = value.strip()

    return value[:150] if value else default


def validate_policy_configuration(policies):
    """Validate custom policy configuration."""

    if not isinstance(policies, dict):
        raise ValueError("Policies must be a dictionary.")

    for policy_name, policy in policies.items():
        if not isinstance(policy_name, str):
            raise ValueError("Policy names must be strings.")

        if not isinstance(policy, dict):
            raise ValueError(
                f"Policy '{policy_name}' must be a dictionary."
            )

        if "enabled" in policy and not isinstance(
            policy["enabled"], bool
        ):
            raise ValueError(
                f"Invalid enabled setting in '{policy_name}'."
            )

    maximum = policies.get("maximum_findings")

    if maximum is not None:
        if not isinstance(maximum, dict):
            raise ValueError("maximum_findings must be a dictionary.")

        limit = maximum.get("limit", 10)

        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or limit < 0
        ):
            raise ValueError("Finding limit must be a non-negative integer.")

    return True


def normalize_findings(findings):
    """Validate and sanitize findings."""

    if not isinstance(findings, list):
        raise ValueError("Findings must be a list.")

    normalized = []

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        category = finding.get("type") or finding.get("category")

        if not isinstance(category, str) or not category.strip():
            continue

        severity = finding.get("severity", "Unknown")

        if not isinstance(severity, str):
            severity = "Unknown"

        normalized.append({
            "type": safe_text(category),
            "severity": severity.strip().capitalize()
        })

    return normalized


def create_violation(policy, category, severity, description, action):
    """Create a privacy-safe policy violation."""

    return {
        "policy": policy,
        "category": category,
        "severity": severity,
        "description": description,
        "required_action": action
    }


def evaluate_security_policies(
    findings,
    policies=None,
    masking_enabled=False
):
    """Evaluate document findings against configured policies."""

    if policies is None:
        policies = DEFAULT_POLICIES

    validate_policy_configuration(policies)
    normalized = normalize_findings(findings)

    violations = []

    def is_enabled(name):
        return policies.get(name, {}).get("enabled", False)

    # Policy 1: Sensitive data masking
    if is_enabled("require_sensitive_data_masking"):
        if normalized and masking_enabled is not True:
            violations.append(
                create_violation(
                    "require_sensitive_data_masking",
                    "All sensitive data",
                    "High",
                    "Sensitive information has not been confirmed as masked.",
                    "Apply masking before sharing or exporting the document."
                )
            )

    # Policy 2: Critical finding restriction
    if is_enabled("block_critical_findings"):
        critical = [
            item for item in normalized
            if item["severity"] == "Critical"
            or item["type"] in CRITICAL_CATEGORIES
        ]

        if critical:
            violations.append(
                create_violation(
                    "block_critical_findings",
                    "Critical sensitive data",
                    "Critical",
                    f"{len(critical)} critical finding(s) require restricted handling.",
                    "Restrict document access and review the critical findings."
                )
            )

    # Policy 3: Credential restriction
    if is_enabled("restrict_credentials"):
        configured = policies["restrict_credentials"].get(
            "categories", []
        )

        if not isinstance(configured, list):
            raise ValueError("Credential categories must be a list.")

        credential_categories = {
            item for item in configured if isinstance(item, str)
        }

        credentials = [
            item for item in normalized
            if item["type"] in credential_categories
        ]

        if credentials:
            violations.append(
                create_violation(
                    "restrict_credentials",
                    "Credentials",
                    "Critical",
                    f"{len(credentials)} credential finding(s) detected.",
                    "Secure credentials and rotate exposed secrets where necessary."
                )
            )

    # Policy 4: Financial data restriction
    if is_enabled("restrict_financial_data"):
        configured = policies["restrict_financial_data"].get(
            "categories", []
        )

        if not isinstance(configured, list):
            raise ValueError("Financial categories must be a list.")

        financial_categories = {
            item for item in configured if isinstance(item, str)
        }

        financial = [
            item for item in normalized
            if item["type"] in financial_categories
        ]

        if financial:
            violations.append(
                create_violation(
                    "restrict_financial_data",
                    "Financial information",
                    "High",
                    f"{len(financial)} financial finding(s) detected.",
                    "Restrict access and apply appropriate financial data protection."
                )
            )

    # Policy 5: Maximum finding limit
    if is_enabled("maximum_findings"):
        limit = policies["maximum_findings"].get("limit", 10)

        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or limit < 0
        ):
            raise ValueError("Invalid maximum finding limit.")

        if len(normalized) > limit:
            violations.append(
                create_violation(
                    "maximum_findings",
                    "Document findings",
                    "Medium",
                    f"Document contains {len(normalized)} findings; limit is {limit}.",
                    "Review the document and reduce unnecessary sensitive data."
                )
            )

    critical_count = sum(
        item["severity"] == "Critical"
        or item["type"] in CRITICAL_CATEGORIES
        for item in normalized
    )

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_findings": len(normalized),
        "critical_findings": critical_count,
        "total_violations": len(violations),
        "policy_status": "VIOLATIONS FOUND" if violations else "PASSED",
        "violations": violations,
        "privacy_safe": True,
        "disclaimer": (
            "Results are based on configured rules and do not establish "
            "legal or regulatory compliance."
        )
    }


def print_policy_report(result):
    """Display security policy evaluation."""

    if not isinstance(result, dict):
        print("Invalid policy report.")
        return

    print("\nSENTINEL AI - SECURITY POLICY REPORT")
    print("=" * 50)

    print("Total Findings:", result["total_findings"])
    print("Critical Findings:", result["critical_findings"])
    print("Total Violations:", result["total_violations"])
    print("Policy Status:", result["policy_status"])

    for index, violation in enumerate(result["violations"], 1):
        print(f"\nViolation {index}")
        print("Policy:", violation["policy"])
        print("Category:", violation["category"])
        print("Severity:", violation["severity"])
        print("Description:", violation["description"])
        print("Required Action:", violation["required_action"])

    print("\nPrivacy Safe:", result["privacy_safe"])
    print("Disclaimer:", result["disclaimer"])


def main():
    sample_findings = [
        {"type": "Password", "severity": "Critical"},
        {"type": "CNIC", "severity": "High"},
        {"type": "Credit Card", "severity": "Critical"},
        {"type": "Email", "severity": "Medium"}
    ]

    result = evaluate_security_policies(
        sample_findings,
        masking_enabled=False
    )

    print_policy_report(result)


if __name__ == "__main__":
    main()
