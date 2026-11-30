
"""
SENTINEL AI - Alert History Manager

Stores and retrieves privacy-safe security alert history.
"""

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ai_engine.security_config import SECURITY_CONFIG


ALLOWED_SEVERITIES = {"Critical", "High", "Medium", "Low"}


def get_history_directory():
    """Return the configured private report directory."""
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

    safe_fields = {
        "alert_id": str(alert.get("alert_id", ""))[:64],
        "alert_type": str(alert.get("alert_type", "Unknown"))[:80],
        "severity": severity,
        "priority": alert.get("priority", 4),
        "document_name": Path(
            str(alert.get("document_name", "Unknown")).replace("\\", "/")
        ).name[:120],
        "description": str(alert.get("description", ""))[:500],
        "recommendation": str(alert.get("recommendation", ""))[:500],
        "action_required": str(alert.get("action_required", ""))[:300],
        "created_at": str(
            alert.get("created_at", datetime.now(timezone.utc).isoformat())
        )[:80]
    }

    if not isinstance(safe_fields["priority"], int) or isinstance(
        safe_fields["priority"], bool
    ):
        safe_fields["priority"] = 4

    return safe_fields


def save_alert_history(alert_result, output_directory=None):
    """Save alerts as a unique JSON history file."""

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
    filename = f"SENTINEL_ALERT_HISTORY_{history_id}.json"
    output_path = output_dir / filename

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
    """Load and validate a stored history file."""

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
    """Filter alerts by severity or document name."""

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

        if document_name and alert.get("document_name") != document_name:
            continue

        filtered.append(alert)

    return filtered


def main():
    print("\nSENTINEL AI - ALERT HISTORY MANAGER")
    print("=" * 42)

    sample = {
        "alerts": [
            {
                "alert_id": "alert001",
                "alert_type": "Document Risk",
                "severity": "Critical",
                "priority": 1,
                "document_name": "employee_records.txt",
                "description": "Document has Critical risk.",
                "recommendation": "Investigate access permissions.",
                "action_required": "Immediate investigation required."
            }
        ]
    }

    try:
        result = save_alert_history(sample)

        print(f"Status: {result['status']}")
        print(f"History ID: {result['history_id']}")
        print(f"Saved Alerts: {result['total_alerts']}")
        print(f"Path: {result['history_path']}")

    except (OSError, ValueError, TypeError) as error:
        print(f"History operation failed: {type(error).__name__}")
        print(f"Error: {error}")


if __name__ == "__main__":
    main()
