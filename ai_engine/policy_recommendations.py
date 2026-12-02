
from datetime import datetime, timezone


POLICY_RECOMMENDATIONS = {
    "block_critical_findings": {
        "priority": "Critical",
        "actions": [
            "Immediately restrict access to the affected document.",
            "Investigate the critical sensitive data exposure.",
            "Mask sensitive information before further processing.",
            "Review access permissions and security controls."
        ]
    },
    "restrict_credentials": {
        "priority": "Critical",
        "actions": [
            "Remove exposed credentials from accessible documents.",
            "Rotate affected passwords and API secrets where exposure is confirmed.",
            "Enable multi-factor authentication.",
            "Review authentication logs for suspicious activity."
        ]
    },
    "restrict_financial_data": {
        "priority": "High",
        "actions": [
            "Restrict access to financial information.",
            "Mask payment card and banking details.",
            "Review financial data handling permissions.",
            "Follow applicable financial data protection requirements."
        ]
    },
    "require_sensitive_data_masking": {
        "priority": "High",
        "actions": [
            "Enable sensitive data masking.",
            "Verify that reports do not expose original sensitive values.",
            "Review masking results before sharing documents."
        ]
    },
    "maximum_findings": {
        "priority": "Medium",
        "actions": [
            "Review documents containing excessive sensitive findings.",
            "Separate sensitive information where appropriate.",
            "Apply data minimization practices."
        ]
    }
}


PRIORITY_ORDER = {
    "Critical": 1,
    "High": 2,
    "Medium": 3,
    "Low": 4
}


def safe_text(value, default="Unknown"):
    """Safely normalize text values."""

    if not isinstance(value, str):
        return default

    value = value.strip()

    return value[:150] if value else default


def normalize_score(value):
    """Normalize risk score between 0 and 100."""

    try:
        score = float(value)

        if score < 0:
            return 0.0

        if score > 100:
            return 100.0

        return round(score, 2)

    except (TypeError, ValueError, OverflowError):
        return 0.0


def get_risk_priority(score):
    """Convert risk score into a priority level."""

    if score >= 90:
        return "Critical"

    if score >= 70:
        return "High"

    if score >= 40:
        return "Medium"

    return "Low"


def generate_policy_recommendations(
    violations,
    risk_score=0
):
    """
    Generate corrective actions from policy violations.

    Does not execute actions automatically.
    """

    if not isinstance(violations, list):
        raise ValueError("Violations must be a list.")

    score = normalize_score(risk_score)

    recommendations = []
    seen_policies = set()

    for violation in violations:

        if not isinstance(violation, dict):
            continue

        policy_name = safe_text(
            violation.get("policy"),
            default=""
        )

        if policy_name not in POLICY_RECOMMENDATIONS:
            continue

        if policy_name in seen_policies:
            continue

        seen_policies.add(policy_name)

        policy_data = POLICY_RECOMMENDATIONS[policy_name]

        recommendations.append({
            "policy": policy_name,
            "priority": policy_data["priority"],
            "actions": list(policy_data["actions"])
        })

    recommendations.sort(
        key=lambda item: PRIORITY_ORDER.get(
            item["priority"], 99
        )
    )

    overall_priority = get_risk_priority(score)

    if score >= 70:
        recommendations.insert(0, {
            "policy": "overall_document_risk",
            "priority": overall_priority,
            "actions": [
                "Prioritize this document for security investigation.",
                "Review all high-risk policy violations.",
                "Verify that sensitive data is properly protected."
            ]
        })

    return {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "risk_score": score,
        "overall_priority": overall_priority,
        "total_policies": len(seen_policies),
        "total_recommendation_groups": len(recommendations),
        "recommendations": recommendations,
        "privacy_safe": True,

        "disclaimer": (
            "Recommendations are advisory. "
            "No security action is executed automatically."
        )
    }


def print_policy_recommendations(result):
    """Print corrective action recommendations."""

    if not isinstance(result, dict):
        raise ValueError("Result must be a dictionary.")

    print("\n" + "=" * 60)
    print("       SENTINEL AI - POLICY RECOMMENDATIONS")
    print("=" * 60)

    print("Risk Score:", result.get("risk_score", 0))
    print("Overall Priority:", result.get("overall_priority"))
    print(
        "Recommendation Groups:",
        result.get("total_recommendation_groups", 0)
    )

    print("\nCORRECTIVE ACTION PLAN")
    print("-" * 60)

    recommendations = result.get("recommendations", [])

    for index, recommendation in enumerate(
        recommendations,
        start=1
    ):
        print(
            f"\n{index}. {recommendation['policy']}"
        )

        print(
            "Priority:",
            recommendation["priority"]
        )

        for action in recommendation["actions"]:
            print("  -", action)

    if not recommendations:
        print("No corrective actions required.")

    print("\nPrivacy Safe:", result.get("privacy_safe", False))
    print(result.get("disclaimer", ""))
    print("=" * 60)


if __name__ == "__main__":
    from ai_engine.security_policy_engine import (
        evaluate_security_policies
    )

    from ai_engine.policy_risk_scoring import (
        calculate_policy_risk
    )

    sample_findings = [
        {"type": "Password", "severity": "Critical"},
        {"type": "Credit Card", "severity": "Critical"},
        {"type": "Email", "severity": "Medium"}
    ]

    policy_result = evaluate_security_policies(
        sample_findings,
        masking_enabled=False
    )

    violations = policy_result["violations"]

    risk_result = calculate_policy_risk(violations)

    recommendations = generate_policy_recommendations(
        violations,
        risk_result["risk_score"]
    )

    print_policy_recommendations(recommendations)
