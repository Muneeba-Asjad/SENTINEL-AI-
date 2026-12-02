
from datetime import datetime, timezone


SEVERITY_WEIGHTS = {
    "CRITICAL": 40,
    "HIGH": 25,
    "MEDIUM": 15,
    "LOW": 5
}


def safe_number(value, default=0):
    try:
        number = int(value)
        return max(0, number)
    except (TypeError, ValueError, OverflowError):
        return default


def normalize_severity(value):
    if not isinstance(value, str):
        return "LOW"

    severity = value.strip().upper()

    if severity not in SEVERITY_WEIGHTS:
        return "LOW"

    return severity


def calculate_policy_risk(violations):
    """
    Calculate a heuristic risk score from policy violations.

    This score is an internal prioritization indicator,
    not a probability of a security breach.
    """

    if not isinstance(violations, list):
        raise ValueError("Violations must be a list.")

    valid_violations = [
        item for item in violations
        if isinstance(item, dict)
    ]

    total_violations = len(valid_violations)

    if total_violations == 0:
        return {
            "risk_score": 0,
            "risk_level": "Low",
            "total_violations": 0,
            "severity_summary": {
                "Critical": 0,
                "High": 0,
                "Medium": 0,
                "Low": 0
            },
            "risk_factors": [],
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "privacy_safe": True
        }

    severity_summary = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    weighted_score = 0
    risk_factors = []

    for violation in valid_violations:
        severity = normalize_severity(
            violation.get("severity")
        )

        severity_summary[severity.title()] += 1

        weighted_score += SEVERITY_WEIGHTS[severity]

    # Repeated policy violations increase investigation priority.
    repetition_penalty = min(
        20,
        max(0, total_violations - 1) * 3
    )

    final_score = min(
        100,
        weighted_score + repetition_penalty
    )

    if severity_summary["Critical"] > 0:
        risk_factors.append(
            "One or more critical policy violations detected."
        )

    if severity_summary["High"] > 0:
        risk_factors.append(
            "High severity policy violations require investigation."
        )

    if total_violations >= 5:
        risk_factors.append(
            "Multiple policy violations increase security exposure."
        )

    if final_score >= 90:
        risk_level = "Critical"
    elif final_score >= 70:
        risk_level = "High"
    elif final_score >= 40:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "risk_score": round(final_score, 2),
        "risk_level": risk_level,
        "total_violations": total_violations,
        "severity_summary": severity_summary,
        "risk_factors": risk_factors,
        "repetition_penalty": repetition_penalty,
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "privacy_safe": True,
        "disclaimer": (
            "Heuristic policy risk score for prioritization, "
            "not a probability of a security breach."
        )
    }


def print_policy_risk_report(result):
    """Print policy risk assessment."""

    if not isinstance(result, dict):
        raise ValueError("Risk result must be a dictionary.")

    print("\n" + "=" * 55)
    print("       SENTINEL AI - POLICY RISK ASSESSMENT")
    print("=" * 55)

    print("\nRISK OVERVIEW")
    print("-" * 55)

    print("Risk Score:", result.get("risk_score", 0), "/ 100")
    print("Risk Level:", result.get("risk_level", "Unknown"))
    print("Total Violations:", result.get("total_violations", 0))

    print("\nSEVERITY DISTRIBUTION")
    print("-" * 55)

    for severity, count in result.get(
        "severity_summary", {}
    ).items():
        print(f"{severity}: {count}")

    print("\nRISK FACTORS")
    print("-" * 55)

    factors = result.get("risk_factors", [])

    if factors:
        for factor in factors:
            print("-", factor)
    else:
        print("No significant risk factors.")

    print("\nPrivacy Safe:", result.get("privacy_safe", False))
    print(result.get("disclaimer", ""))
    print("=" * 55)


if __name__ == "__main__":
    sample_violations = [
        {"policy": "block_critical_findings", "severity": "Critical"},
        {"policy": "restrict_credentials", "severity": "High"},
        {"policy": "restrict_financial_data", "severity": "Medium"}
    ]

    result = calculate_policy_risk(sample_violations)

    print_policy_risk_report(result)
