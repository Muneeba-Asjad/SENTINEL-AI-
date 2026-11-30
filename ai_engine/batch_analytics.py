
"""
SENTINEL AI - Advanced Alert History Manager

Stores, retrieves, searches and filters privacy-safe alerts.
"""

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ai_engine.security_config import SECURITY_CONFIG


ALLOWED_SEVERITIES = {"Critical", "High", "Medium", "Low"}


def get_history_directory():
    return Path(
        SECURITY_CONFIG.get("REPORT_DIRECTORY", "reports")
    )


def validate_alert(alert):
    """Validate and sanitize an alert before storage."""

    if not isinstance(alert, dict):
        raise TypeError("Alert must be a dictionary.")

    severity = alert.get("severity")

    if severity not in ALLOWED_SEVERITIES:
        raise ValueError("Invalid alert severity.")

    document_name = str(
        alert.get("document_name", "Unknown")
    ).replace("\\", "/")

    safe_fields = {
        "alert_id": str(alert.get("alert_id", ""))[:64],
        "alert_type": str(alert.get("alert_type", "Unknown"))[:80],
        "severity": severity,
        "priority": alert.get("priority", 4),
        "document_name": Path(document_name).name[:120],
        "description": str(alert.get("description", ""))[:500],
        "recommendation": str(alert.get("recommendation", ""))[:500],
        "action_required": str(alert.get("action_required", ""))[:300],
        "created_at": str(
            alert.get(
                "created_at",
                datetime.now(timezone.utc).isoformat()
            )
        )[:80]
    }

    if (
        isinstance(safe_fields["priority"], bool)
        or not isinstance(safe_fields["priority"], int)
    ):
        safe_fields["priority"] = 4

    return safe_fields


def save_alert_history(alert_result, output_directory=None):
    """Save privacy-safe alerts to a unique JSON file."""

    if not isinstance(alert_result, dict):
        raise TypeError("Alert result must be a dictionary.")

    alerts = alert_result.get("alerts")

    if not isinstance(alerts, list):
        raise ValueError("Alert result must contain an alerts list.")

    safe_alerts = [validate_alert(alert) for alert in alerts]

    output_dir = (
        Path(output_directory)
        if output_directory is not None
        else get_history_directory()
    )

    output_dir.mkdir(parents=True, exist_ok=True)

    history_id = uuid.uuid4().hex
    output_path = output_dir / (
        f"SENTINEL_ALERT_HISTORY_{history_id}.json"
    )

    history = {
        "history_id": history_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "total_alerts": len(safe_alerts),
        "privacy_safe": True,
        "alerts": safe_alerts
    }

    with output_path.open("x", encoding="utf-8") as file:
        json.dump(history, file, indent=4, ensure_ascii=False)

    return {
        "status": "success",
        "history_id": history_id,
        "history_path": str(output_path),
        "total_alerts": len(safe_alerts)
    }


def load_alert_history(history_path):
    """Load a single alert history file."""

    path = Path(history_path)

    if path.is_symlink() or not path.is_file():
        raise FileNotFoundError("Alert history file not found.")

    if path.suffix.lower() != ".json":
        raise ValueError("Only JSON history files are supported.")

    with path.open("r", encoding="utf-8") as file:
        history = json.load(file)

    if not isinstance(history, dict):
        raise ValueError("Invalid alert history format.")

    if not isinstance(history.get("alerts"), list):
        raise ValueError("Alert history has no valid alerts list.")

    return history


def filter_alerts(alerts, severity=None, document_name=None):
    """Filter alerts by severity and document name."""

    if not isinstance(alerts, list):
        raise TypeError("Alerts must be a list.")

    if severity is not None and severity not in ALLOWED_SEVERITIES:
        raise ValueError("Invalid severity filter.")

    filtered = []

    for alert in alerts:
        if not isinstance(alert, dict):
            continue

        if severity and alert.get("severity") != severity:
            continue

        if (
            document_name
            and str(alert.get("document_name", "")).casefold()
            != str(document_name).casefold()
        ):
            continue

        filtered.append(alert)

    return filtered


def search_alert_history(
    search_text=None,
    severity=None,
    document_name=None,
    history_directory=None
):
    """
    Search all saved alert history JSON files.

    Searches alert descriptions, recommendations, alert types
    and document names. Does not search raw sensitive values.
    """

    directory = (
        Path(history_directory)
        if history_directory is not None
        else get_history_directory()
    )

    if not directory.exists() or not directory.is_dir():
        return {
            "status": "success",
            "total_history_files": 0,
            "total_matching_alerts": 0,
            "results": []
        }

    if severity is not None and severity not in ALLOWED_SEVERITIES:
        raise ValueError("Invalid severity filter.")

    query = str(search_text).strip().casefold() if search_text else ""

    results = []
    history_count = 0

    for path in directory.glob("SENTINEL_ALERT_HISTORY_*.json"):

        if path.is_symlink() or not path.is_file():
            continue

        try:
            history = load_alert_history(path)
        except (OSError, ValueError, json.JSONDecodeError):
            continue

        history_count += 1

        alerts = filter_alerts(
            history["alerts"],
            severity=severity,
            document_name=document_name
        )

        for alert in alerts:
            searchable_text = " ".join([
                str(alert.get("alert_type", "")),
                str(alert.get("document_name", "")),
                str(alert.get("description", "")),
                str(alert.get("recommendation", ""))
            ]).casefold()

            if query and query not in searchable_text:
                continue

            results.append({
                "history_id": history.get("history_id"),
                "alert": alert
            })

    return {
        "status": "success",
        "total_history_files": history_count,
        "total_matching_alerts": len(results),
        "results": results
    }


def main():
    print("\nSENTINEL AI - ALERT HISTORY SEARCH")
    print("=" * 42)

    query = input("Search keyword (Enter for all): ").strip()
    severity = input(
        "Severity (Critical/High/Medium/Low or Enter): "
    ).strip()

    if not severity:
        severity = None

    try:
        result = search_alert_history(
            search_text=query or None,
            severity=severity
        )

        print(f"\nHistory Files: {result['total_history_files']}")
        print(f"Matching Alerts: {result['total_matching_alerts']}")

        for index, item in enumerate(result["results"], start=1):
            alert = item["alert"]
            print(f"\nAlert {index}")
            print(f"Document: {alert['document_name']}")
            print(f"Severity: {alert['severity']}")
            print(f"Type: {alert['alert_type']}")
            print(f"Description: {alert['description']}")

    except (OSError, ValueError, TypeError) as error:
        print(f"Search failed: {type(error).__name__}: {error}")


if __name__ == "__main__":
    main()
