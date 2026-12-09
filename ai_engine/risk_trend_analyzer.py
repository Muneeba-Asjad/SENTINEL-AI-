
"""
SENTINEL AI - Risk Trend Analyzer

Compares two batch analytics snapshots.
This is historical comparison, not live monitoring.
"""

from datetime import datetime, timezone


def validate_snapshot(snapshot, label):
    """Validate a batch analytics snapshot."""

    if not isinstance(snapshot, dict):
        raise TypeError(f"{label} snapshot must be a dictionary.")

    overview = snapshot.get("overview")

    if not isinstance(overview, dict):
        raise ValueError(f"{label} snapshot has no valid overview.")

    distribution = snapshot.get("risk_distribution")

    if not isinstance(distribution, dict):
        raise ValueError(f"{label} snapshot has no risk distribution.")

    return overview, distribution


def safe_count(value):
    """Convert a non-negative integer count safely."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0

    if value < 0 or value != value or value in (float("inf"), float("-inf")):
        return 0

    return int(value)


def safe_score(value):
    """Normalize risk scores to the 0-100 range."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0

    if value != value or value in (float("inf"), float("-inf")):
        return 0.0

    return round(max(0.0, min(100.0, float(value))), 2)


def compare_batch_snapshots(previous, current):
    """
    Compare two analytics snapshots.

    Positive risk change means risk increased.
    Negative risk change means risk decreased.
    """

    old_overview, old_distribution = validate_snapshot(
        previous, "Previous"
    )
    new_overview, new_distribution = validate_snapshot(
        current, "Current"
    )

    old_average = safe_score(
        old_overview.get("average_risk_score", 0)
    )
    new_average = safe_score(
        new_overview.get("average_risk_score", 0)
    )

    old_critical = safe_count(old_distribution.get("Critical", 0))
    new_critical = safe_count(new_distribution.get("Critical", 0))

    old_documents = safe_count(
        old_overview.get("total_documents", 0)
    )
    new_documents = safe_count(
        new_overview.get("total_documents", 0)
    )

    old_findings = safe_count(
        old_overview.get("total_findings", 0)
    )
    new_findings = safe_count(
        new_overview.get("total_findings", 0)
    )

    risk_change = round(new_average - old_average, 2)
    critical_change = new_critical - old_critical

    if risk_change > 0:
        trend = "Increasing"
    elif risk_change < 0:
        trend = "Decreasing"
    else:
        trend = "Stable"

    return {
        "status": "success",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "comparison": {
            "previous_average_risk": old_average,
            "current_average_risk": new_average,
            "risk_change": risk_change,
            "risk_trend": trend,
            "previous_critical_documents": old_critical,
            "current_critical_documents": new_critical,
            "critical_document_change": critical_change,
            "document_count_change": new_documents - old_documents,
            "finding_count_change": new_findings - old_findings
        },
        "interpretation": (
            "Average document risk increased."
            if risk_change > 0 else
            "Average document risk decreased."
            if risk_change < 0 else
            "Average document risk remained unchanged."
        ),
        "privacy_safe": True
    }


def print_risk_trend_report(result):
    """Display a readable risk trend report."""

    comparison = result["comparison"]

    print("\nSENTINEL AI - RISK TREND REPORT")
    print("=" * 42)
    print(
        f"Previous Average Risk: "
        f"{comparison['previous_average_risk']}"
    )
    print(
        f"Current Average Risk: "
        f"{comparison['current_average_risk']}"
    )
    print(f"Risk Change: {comparison['risk_change']:+.2f}")
    print(f"Risk Trend: {comparison['risk_trend']}")
    print(
        f"Critical Documents Change: "
        f"{comparison['critical_document_change']:+d}"
    )
    print(
        f"Document Count Change: "
        f"{comparison['document_count_change']:+d}"
    )
    print(
        f"Finding Count Change: "
        f"{comparison['finding_count_change']:+d}"
    )
    print(f"\nInterpretation: {result['interpretation']}")


if __name__ == "__main__":
    previous_snapshot = {
        "overview": {
            "total_documents": 10,
            "average_risk_score": 45,
            "total_findings": 20
        },
        "risk_distribution": {
            "Critical": 2,
            "High": 3,
            "Medium": 3,
            "Low": 2
        }
    }

    current_snapshot = {
        "overview": {
            "total_documents": 12,
            "average_risk_score": 62.5,
            "total_findings": 29
        },
        "risk_distribution": {
            "Critical": 4,
            "High": 3,
            "Medium": 3,
            "Low": 2
        }
    }

    report = compare_batch_snapshots(
        previous_snapshot,
        current_snapshot
    )
    print_risk_trend_report(report)
