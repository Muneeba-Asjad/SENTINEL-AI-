
from collections import Counter
from datetime import datetime, timezone


def safe_number(value, default=0):
    """Convert a value into a safe non-negative number."""
    try:
        number = int(value)
        return max(0, number)
    except (TypeError, ValueError, OverflowError):
        return default


def normalize_text(value, default="Unknown"):
    """Safely normalize text fields."""
    if not isinstance(value, str):
        return default

    value = value.strip()
    return value[:100] if value else default


def analyze_policy_analytics(policy_result):
    """
    Generate dashboard-ready analytics from security policy results.

    Expected input:
        Result returned by evaluate_security_policies().
    """

    if not isinstance(policy_result, dict):
        raise ValueError("Policy result must be a dictionary.")

    violations = policy_result.get("violations", [])

    if not isinstance(violations, list):
        raise ValueError("Violations must be a list.")

    total_findings = safe_number(
        policy_result.get("total_findings", 0)
    )

    total_violations = len(violations)

    policy_counts = Counter()
    severity_counts = Counter()

    for violation in violations:
        if not isinstance(violation, dict):
            continue

        policy_name = normalize_text(
            violation.get("policy")
        )

        severity = normalize_text(
            violation.get("severity"),
            default="Unspecified"
        ).title()

        policy_counts[policy_name] += 1
        severity_counts[severity] += 1

    status = normalize_text(
        policy_result.get("policy_status"),
        default="Unknown"
    ).upper()

    if status not in ("PASSED", "VIOLATIONS FOUND"):
        status = "UNKNOWN"

    if total_violations == 0 and status == "VIOLATIONS FOUND":
        status = "UNKNOWN"

    highest_severity = "None"

    severity_order = [
        "Critical",
        "High",
        "Medium",
        "Low"
    ]

    for severity in severity_order:
        if severity_counts.get(severity, 0) > 0:
            highest_severity = severity
            break

    analytics = {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "overview": {
            "total_findings": total_findings,
            "total_violations": total_violations,
            "policy_status": status,
            "policies_triggered": len(policy_counts),
            "highest_severity": highest_severity
        },

        "policy_distribution": dict(
            sorted(policy_counts.items())
        ),

        "severity_distribution": {
            severity: severity_counts.get(severity, 0)
            for severity in severity_order
        },

        "privacy_safe": True
    }

    return analytics


def print_policy_analytics(analytics):
    """Print a readable policy analytics report."""

    if not isinstance(analytics, dict):
        raise ValueError("Analytics must be a dictionary.")

    overview = analytics.get("overview", {})

    if not isinstance(overview, dict):
        raise ValueError("Invalid analytics overview.")

    print("\n" + "=" * 55)
    print("       SENTINEL AI - POLICY ANALYTICS")
    print("=" * 55)

    print("\nPOLICY OVERVIEW")
    print("-" * 55)

    print(
        "Total Findings:",
        safe_number(overview.get("total_findings"))
    )

    print(
        "Total Violations:",
        safe_number(overview.get("total_violations"))
    )

    print(
        "Policy Status:",
        normalize_text(overview.get("policy_status"))
    )

    print(
        "Policies Triggered:",
        safe_number(overview.get("policies_triggered"))
    )

    print(
        "Highest Severity:",
        normalize_text(overview.get("highest_severity"))
    )

    print("\nPOLICY DISTRIBUTION")
    print("-" * 55)

    policies = analytics.get("policy_distribution", {})

    if isinstance(policies, dict) and policies:
        for policy, count in sorted(policies.items()):
            print(f"{policy}: {safe_number(count)}")
    else:
        print("No policy violations.")

    print("\nSEVERITY DISTRIBUTION")
    print("-" * 55)

    severities = analytics.get("severity_distribution", {})

    if isinstance(severities, dict):
        for severity in ("Critical", "High", "Medium", "Low"):
            print(
                f"{severity}: "
                f"{safe_number(severities.get(severity))}"
            )

    print("\nPrivacy Safe:", analytics.get("privacy_safe", False))
    print("=" * 55)


if __name__ == "__main__":
    from ai_engine.security_policy_engine import (
        evaluate_security_policies
    )

    sample_findings = [
        {"type": "Password", "severity": "Critical"},
        {"type": "CNIC", "severity": "High"},
        {"type": "Credit Card", "severity": "Critical"},
        {"type": "Email", "severity": "Medium"}
    ]

    policy_result = evaluate_security_policies(
        sample_findings,
        masking_enabled=False
    )

    analytics = analyze_policy_analytics(policy_result)

    print_policy_analytics(analytics)
