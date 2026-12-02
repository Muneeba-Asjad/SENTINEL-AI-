
"""
SENTINEL AI - Policy Security Assessment

Combines:
1. Security policy evaluation
2. Policy risk scoring
3. Policy recommendations
4. Privacy-safe assessment summary
"""

from datetime import datetime, timezone

from ai_engine.security_policy_engine import evaluate_security_policies
from ai_engine.policy_risk_scoring import calculate_policy_risk
from ai_engine.policy_recommendations import generate_policy_recommendations


def validate_findings(findings):
    """Validate the input findings list."""

    if not isinstance(findings, list):
        raise ValueError("Findings must be provided as a list.")

    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Every finding must be a dictionary.")

    return findings


def build_assessment_summary(policy_result, risk_result, recommendations):
    """Build a privacy-safe summary of the assessment."""

    total_violations = policy_result.get("total_violations", 0)

    risk_score = risk_result.get("risk_score", 0)
    risk_level = risk_result.get("risk_level", "Unknown")

    if total_violations == 0:
        status = "PASSED"
    else:
        status = "REVIEW_REQUIRED"

    return {
        "assessment_status": status,
        "policy_status": policy_result.get(
            "policy_status", "UNKNOWN"
        ),
        "total_findings": policy_result.get("total_findings", 0),
        "total_violations": total_violations,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "recommendation_groups": recommendations.get(
            "total_recommendation_groups", 0
        ),
    }


def assess_security_policies(
    findings,
    policies=None,
    masking_enabled=False
):
    """
    Run a complete policy security assessment.

    This function generates recommendations only.
    It does not automatically block files or modify documents.
    """

    validate_findings(findings)

    policy_result = evaluate_security_policies(
        findings,
        policies=policies,
        masking_enabled=masking_enabled
    )

    violations = policy_result.get("violations", [])

    if not isinstance(violations, list):
        raise ValueError("Policy engine returned invalid violations.")

    risk_result = calculate_policy_risk(violations)

    risk_score = risk_result.get("risk_score", 0)

    recommendations = generate_policy_recommendations(
        violations,
        risk_score=risk_score
    )

    summary = build_assessment_summary(
        policy_result,
        risk_result,
        recommendations
    )

    return {
        "system": "SENTINEL AI",
        "module": "Policy Security Assessment",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": "completed",
        "summary": summary,
        "policy_evaluation": policy_result,
        "risk_assessment": risk_result,
        "recommendations": recommendations,
        "privacy_safe": True,
        "disclaimer": (
            "This is a rule-based security assessment. "
            "It does not certify compliance or automatically "
            "enforce security controls."
        ),
    }


def print_assessment_report(result):
    """Print a readable assessment report."""

    if not isinstance(result, dict):
        print("Invalid assessment result.")
        return

    summary = result.get("summary", {})

    print("\n" + "=" * 55)
    print("       SENTINEL AI - POLICY SECURITY ASSESSMENT")
    print("=" * 55)

    print(f"Assessment Status : {summary.get('assessment_status')}")
    print(f"Policy Status     : {summary.get('policy_status')}")
    print(f"Total Findings    : {summary.get('total_findings')}")
    print(f"Total Violations  : {summary.get('total_violations')}")
    print(f"Risk Score        : {summary.get('risk_score')}/100")
    print(f"Risk Level        : {summary.get('risk_level')}")
    print(
        "Recommendation Groups : "
        f"{summary.get('recommendation_groups')}"
    )

    print("-" * 55)
    print("Privacy Safe      :", result.get("privacy_safe"))
    print("=" * 55)


if __name__ == "__main__":

    sample_findings = [
        {
            "type": "Password",
            "severity": "Critical",
            "risk_score": 95,
            "value": "ExampleSecret123!"
        },
        {
            "type": "Credit Card",
            "severity": "Critical",
            "risk_score": 95,
            "value": "4111111111111111"
        },
        {
            "type": "Email",
            "severity": "Medium",
            "risk_score": 40,
            "value": "example@test.com"
        }
    ]

    assessment = assess_security_policies(
        sample_findings,
        masking_enabled=False
    )

    print_assessment_report(assessment)
