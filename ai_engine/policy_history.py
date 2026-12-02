
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path


HISTORY_DIRECTORY = Path("reports") / "policy_history"


def safe_number(value, default=0):
    try:
        number = int(value)
        return max(0, number)
    except (TypeError, ValueError, OverflowError):
        return default


def validate_policy_record(record):
    """Validate and sanitize one policy evaluation record."""

    if not isinstance(record, dict):
        raise ValueError("Policy record must be a dictionary.")

    overview = record.get("overview")

    if not isinstance(overview, dict):
        raise ValueError("Policy overview must be a dictionary.")

    status = overview.get("policy_status", "UNKNOWN")

    if status not in ("PASSED", "VIOLATIONS FOUND", "UNKNOWN"):
        status = "UNKNOWN"

    return {
        "record_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_findings": safe_number(
            overview.get("total_findings")
        ),
        "total_violations": safe_number(
            overview.get("total_violations")
        ),
        "policies_triggered": safe_number(
            overview.get("policies_triggered")
        ),
        "policy_status": status,
        "highest_severity": str(
            overview.get("highest_severity", "None")
        )[:30],
        "privacy_safe": True
    }


def save_policy_history(record, output_directory=None):
    """Save one sanitized policy evaluation."""

    safe_record = validate_policy_record(record)

    directory = (
        Path(output_directory)
        if output_directory is not None
        else HISTORY_DIRECTORY
    )

    directory.mkdir(parents=True, exist_ok=True)

    file_path = directory / (
        f"policy_{safe_record['record_id']}.json"
    )

    with file_path.open(
        "x",
        encoding="utf-8"
    ) as file:
        json.dump(
            safe_record,
            file,
            indent=4,
            ensure_ascii=False
        )

    return {
        "success": True,
        "record_id": safe_record["record_id"],
        "file_path": str(file_path),
        "privacy_safe": True
    }


def load_policy_history(history_directory=None):
    """Load valid policy history records."""

    directory = (
        Path(history_directory)
        if history_directory is not None
        else HISTORY_DIRECTORY
    )

    if not directory.exists():
        return []

    if not directory.is_dir() or directory.is_symlink():
        raise ValueError("Invalid policy history directory.")

    records = []

    for file_path in sorted(directory.glob("policy_*.json")):
        if file_path.is_symlink() or not file_path.is_file():
            continue

        try:
            with file_path.open("r", encoding="utf-8") as file:
                record = json.load(file)

            if not isinstance(record, dict):
                continue

            records.append({
                "record_id": str(record.get("record_id", "")),
                "timestamp": str(record.get("timestamp", "")),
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
                ),
                "privacy_safe": True
            })

        except (
            OSError,
            UnicodeError,
            json.JSONDecodeError
        ):
            continue

    return records


def compare_policy_history(records):
    """Compare the oldest and newest available records."""

    if not isinstance(records, list):
        raise ValueError("Records must be a list.")

    valid_records = [
        record for record in records
        if isinstance(record, dict)
    ]

    if len(valid_records) < 2:
        return {
            "comparison_available": False,
            "message": "At least two records are required."
        }

    previous = valid_records[-2]
    latest = valid_records[-1]

    previous_count = safe_number(
        previous.get("total_violations")
    )

    latest_count = safe_number(
        latest.get("total_violations")
    )

    change = latest_count - previous_count

    if change > 0:
        trend = "INCREASED"
    elif change < 0:
        trend = "DECREASED"
    else:
        trend = "UNCHANGED"

    return {
        "comparison_available": True,
        "previous_violations": previous_count,
        "latest_violations": latest_count,
        "change": change,
        "trend": trend,
        "privacy_safe": True
    }


def print_policy_history(records):
    """Print saved policy evaluation history."""

    print("\n" + "=" * 55)
    print("       SENTINEL AI - POLICY HISTORY")
    print("=" * 55)

    if not records:
        print("No policy history records found.")
        return

    for index, record in enumerate(records, start=1):
        print(f"\nRecord {index}")
        print("-" * 40)
        print("Timestamp:", record.get("timestamp"))
        print("Status:", record.get("policy_status"))
        print(
            "Total Findings:",
            safe_number(record.get("total_findings"))
        )
        print(
            "Total Violations:",
            safe_number(record.get("total_violations"))
        )
        print(
            "Highest Severity:",
            record.get("highest_severity", "None")
        )

    comparison = compare_policy_history(records)

    print("\nHISTORICAL COMPARISON")
    print("-" * 40)

    if comparison["comparison_available"]:
        print("Trend:", comparison["trend"])
        print("Change:", comparison["change"])
    else:
        print(comparison["message"])

    print("=" * 55)


if __name__ == "__main__":
    from ai_engine.security_policy_analytics import (
        analyze_policy_analytics
    )
    from ai_engine.security_policy_engine import (
        evaluate_security_policies
    )

    sample_findings = [
        {"type": "Password", "severity": "Critical"},
        {"type": "CNIC", "severity": "High"}
    ]

    policy_result = evaluate_security_policies(
        sample_findings,
        masking_enabled=False
    )

    analytics = analyze_policy_analytics(policy_result)

    saved = save_policy_history(analytics)

    print("History saved:", saved["success"])

    records = load_policy_history()
    print_policy_history(records)
