
from collections import Counter
from datetime import datetime, timezone


def safe_number(value, default=0):
    try:
        number = int(value)
        return max(0, number)
    except (TypeError, ValueError, OverflowError):
        return default


def validate_history(records):
    """Validate historical policy records."""

    if not isinstance(records, list):
        raise ValueError("History must be a list.")

    validated = []

    for record in records:
        if not isinstance(record, dict):
            continue

        validated.append({
            "total_findings": safe_number(
                record.get("total_findings")
            ),
            "total_violations": safe_number(
                record.get("total_violations")
            ),
            "policies_triggered": safe_number(
                record.get("policies_triggered")
            ),
            "policy_status": str(
                record.get("policy_status", "UNKNOWN")
            ),
            "highest_severity": str(
                record.get("highest_severity", "None")
            )
        })

    return validated


def calculate_percentage_change(previous, current):
    """Calculate percentage change without division by zero."""

    if previous == 0:
        if current == 0:
            return 0.0
        return 100.0

    return round(
        ((current - previous) / previous) * 100,
        2
    )


def analyze_policy_trends(records):
    """Analyze changes across historical policy evaluations."""

    history = validate_history(records)

    if not history:
        return {
            "status": "insufficient_data",
            "message": "No valid policy history records available.",
            "privacy_safe": True
        }

    violation_values = [
        record["total_violations"]
        for record in history
    ]

    finding_values = [
        record["total_findings"]
        for record in history
    ]

    total_records = len(history)

    average_violations = round(
        sum(violation_values) / total_records,
        2
    )

    average_findings = round(
        sum(finding_values) / total_records,
        2
    )

    severity_counts = Counter(
        record["highest_severity"].title()
        for record in history
    )

    if total_records < 2:
        trend = "INSUFFICIENT DATA"
        change = 0
        percentage_change = 0.0
    else:
        previous = violation_values[-2]
        latest = violation_values[-1]

        change = latest - previous

        percentage_change = calculate_percentage_change(
            previous,
            latest
        )

        if change > 0:
            trend = "WORSENING"
        elif change < 0:
            trend = "IMPROVING"
        else:
            trend = "STABLE"

    return {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "status": "completed",

        "summary": {
            "total_records": total_records,
            "average_violations": average_violations,
            "average_findings": average_findings,
            "latest_violations": violation_values[-1],
            "latest_findings": finding_values[-1],
            "violation_change": change,
            "violation_percentage_change": percentage_change,
            "overall_trend": trend
        },

        "severity_distribution": dict(
            sorted(severity_counts.items())
        ),

        "privacy_safe": True,

        "disclaimer": (
            "Historical trend analysis is informational. "
            "It does not predict future security incidents."
        )
    }


def print_policy_trends(result):
    """Display policy trend analysis."""

    if not isinstance(result, dict):
        raise ValueError("Result must be a dictionary.")

    print("\n" + "=" * 55)
    print("       SENTINEL AI - POLICY TREND ANALYSIS")
    print("=" * 55)

    if result.get("status") != "completed":
        print(result.get("message", "Insufficient data."))
        print("=" * 55)
        return

    summary = result["summary"]

    print("\nHISTORICAL SUMMARY")
    print("-" * 55)

    print("Records:", summary["total_records"])
    print("Average Violations:", summary["average_violations"])
    print("Average Findings:", summary["average_findings"])
    print("Latest Violations:", summary["latest_violations"])
    print("Latest Findings:", summary["latest_findings"])

    print("\nTREND")
    print("-" * 55)

    print("Overall Trend:", summary["overall_trend"])
    print("Violation Change:", summary["violation_change"])
    print(
        "Percentage Change:",
        str(summary["violation_percentage_change"]) + "%"
    )

    print("\nSEVERITY DISTRIBUTION")
    print("-" * 55)

    for severity, count in result[
        "severity_distribution"
    ].items():
        print(f"{severity}: {count}")

    print("\nPrivacy Safe:", result["privacy_safe"])
    print(result["disclaimer"])

    print("=" * 55)


if __name__ == "__main__":
    from ai_engine.policy_history import load_policy_history

    records = load_policy_history()

    result = analyze_policy_trends(records)

    print_policy_trends(result)
