
"""
SENTINEL AI - Security Policy Dashboard Engine

Converts policy assessment results into dashboard-ready analytics.
"""

from datetime import datetime, timezone


def safe_number(value, default=0):
    """Convert a value into a safe non-negative number."""

    try:
        number = float(value)

        if number < 0:
            return default

        return number

    except (TypeError, ValueError, OverflowError):
        return default


def normalize_text(value, default="Unknown"):
    """Normalize text safely."""

    if not isinstance(value, str):
        return default

    value = value.strip()

    return value if value else default


def analyze_policy_dashboard(assessment):
    """
    Generate dashboard analytics from a policy assessment.

    Raw sensitive values are not included in dashboard output.
    """

    if not isinstance(assessment, dict):
        raise ValueError("Assessment must be a dictionary.")

    # Required assessment sections
    required_sections = [
        "summary",
        "policy_evaluation",
        "risk_assessment",
        "recommendations",
    ]

    for section in required_sections:
        if section not in assessment:
            raise ValueError(
                f"Missing required assessment section: {section}"
            )

    summary = assessment["summary"]
    policy_result = assessment["policy_evaluation"]
    risk_result = assessment["risk_assessment"]
    recommendation_result = assessment["recommendations"]

    if not isinstance(summary, dict):
        raise ValueError("Assessment summary must be a dictionary.")

    if not isinstance(policy_result, dict):
        raise ValueError("Policy evaluation must be a dictionary.")

    if not isinstance(risk_result, dict):
        raise ValueError("Risk assessment must be a dictionary.")

    if not isinstance(recommendation_result, dict):
        raise ValueError("Recommendations must be a dictionary.")

    violations = policy_result.get("violations", [])

    if not isinstance(violations, list):
        raise ValueError("Policy violations must be a list.")

    total_findings = int(
        safe_number(summary.get("total_findings"))
    )

    total_violations = int(
        safe_number(summary.get("total_violations"))
    )

    risk_score = min(
        100,
        safe_number(summary.get("risk_score"))
    )

    risk_level = normalize_text(
        summary.get("risk_level")
    )

    assessment_status = normalize_text(
        summary.get("assessment_status")
    )

    policy_status = normalize_text(
        summary.get("policy_status")
    )

    policy_distribution = {}
    severity_distribution = {}

    for violation in violations:

        if not isinstance(violation, dict):
            continue

        policy = normalize_text(
            violation.get("policy")
        )

        severity = normalize_text(
            violation.get("severity")
        )

        policy_distribution[policy] = (
            policy_distribution.get(policy, 0) + 1
        )

        severity_distribution[severity] = (
            severity_distribution.get(severity, 0) + 1
        )

    priority = normalize_text(
        recommendation_result.get("overall_priority")
    )

    recommendation_groups = int(
        safe_number(
            recommendation_result.get(
                "total_recommendation_groups"
            )
        )
    )

    if total_violations == 0:
        security_status = "SECURE"
    elif risk_score >= 90:
        security_status = "CRITICAL"
    elif risk_score >= 70:
        security_status = "HIGH RISK"
    elif risk_score >= 40:
        security_status = "MODERATE RISK"
    else:
        security_status = "REVIEW REQUIRED"

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dashboard_status": "completed",

        "overview": {
            "assessment_status": assessment_status,
            "policy_status": policy_status,
            "security_status": security_status,
            "total_findings": total_findings,
            "total_violations": total_violations,
            "risk_score": round(risk_score, 2),
            "risk_level": risk_level,
            "overall_priority": priority,
            "recommendation_groups": recommendation_groups,
        },

        "policy_distribution": policy_distribution,
        "severity_distribution": severity_distribution,

        "risk_indicator": {
            "score": round(risk_score, 2),
            "level": risk_level,
            "maximum_score": 100,
        },

        "privacy_safe": True,

        "disclaimer": (
            "Dashboard analytics are based on rule-based policy "
            "assessment results and do not represent legal "
            "compliance certification."
        ),
    }


def print_policy_dashboard(dashboard):
    """Print dashboard analytics."""

    if not isinstance(dashboard, dict):
        print("Invalid dashboard data.")
        return

    overview = dashboard.get("overview", {})

    print("\n" + "=" * 55)
    print("       SENTINEL AI - SECURITY POLICY DASHBOARD")
    print("=" * 55)

    print(
        "Security Status:",
        overview.get("security_status", "Unknown")
    )

    print(
        "Assessment:",
        overview.get("assessment_status", "Unknown")
    )

    print(
        "Total Findings:",
        overview.get("total_findings", 0)
    )

    print(
        "Policy Violations:",
        overview.get("total_violations", 0)
    )

    print(
        "Risk Score:",
        f"{overview.get('risk_score', 0)}/100"
    )

    print(
        "Risk Level:",
        overview.get("risk_level", "Unknown")
    )

    print(
        "Recommendation Groups:",
        overview.get("recommendation_groups", 0)
    )

    print("\nPolicy Distribution:")

    for policy, count in dashboard.get(
        "policy_distribution", {}
    ).items():
        print(f"  {policy}: {count}")

    print("\nSeverity Distribution:")

    for severity, count in dashboard.get(
        "severity_distribution", {}
    ).items():
        print(f"  {severity}: {count}")

    print("\nPrivacy Safe:", dashboard.get("privacy_safe"))
    print("=" * 55)


if __name__ == "__main__":

    from ai_engine.policy_assessment import (
        assess_security_policies
    )

    sample_findings = [
        {
            "type": "Password",
            "severity": "Critical",
            "risk_score": 95,
            "value": "ExampleSecret123!",
        },
        {
            "type": "Credit Card",
            "severity": "Critical",
            "risk_score": 95,
            "value": "4111111111111111",
        },
        {
            "type": "Email",
            "severity": "Medium",
            "risk_score": 40,
            "value": "example@test.com",
        },
    ]

    assessment = assess_security_policies(
        sample_findings,
        masking_enabled=False
    )

    dashboard = analyze_policy_dashboard(assessment)

    print_policy_dashboard(dashboard)
