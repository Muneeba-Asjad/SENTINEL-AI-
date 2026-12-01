
import json
import uuid
from pathlib import Path
from datetime import datetime, timezone

from ai_engine.security_config import SECURITY_CONFIG


def get_history_directory():
    directory = Path(SECURITY_CONFIG.get("REPORT_DIRECTORY", "reports"))
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def validate_alert(alert):
    """Return a privacy-safe alert without raw sensitive values."""

    if not isinstance(alert, dict):
        return {}

    safe_fields = (
        "alert_id",
        "alert_type",
        "severity",
        "document_name",
        "description",
        "recommendation",
        "priority",
        "timestamp",
    )

    return {
        key: alert[key]
        for key in safe_fields
        if key in alert
    }


def save_alert_history(alerts, history_directory=None):
    """Save sanitized alerts in a unique JSON history file."""

    if not isinstance(alerts, list):
        return False

    directory = (
        Path(history_directory)
        if history_directory is not None
        else get_history_directory()
    )

    directory.mkdir(parents=True, exist_ok=True)

    safe_alerts = [
        validate_alert(alert)
        for alert in alerts
        if validate_alert(alert)
    ]

    report = {
        "history_id": uuid.uuid4().hex,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_alerts": len(safe_alerts),
        "alerts": safe_alerts,
    }

    file_path = directory / (
        f"SENTINEL_ALERT_HISTORY_{report['history_id']}.json"
    )

    try:
        with file_path.open("x", encoding="utf-8") as file:
            json.dump(report, file, indent=4, ensure_ascii=False)

        return str(file_path)

    except (OSError, ValueError):
        return False


def load_alert_history(file_path):
    """Load alert history while rejecting symbolic links."""

    path = Path(file_path)

    try:
        if path.is_symlink() or not path.is_file():
            return []

        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        if isinstance(data, dict):
            alerts = data.get("alerts", [])
        elif isinstance(data, list):
            alerts = data
        else:
            return []

        if not isinstance(alerts, list):
            return []

        return [
            validate_alert(alert)
            for alert in alerts
            if validate_alert(alert)
        ]

    except (OSError, ValueError, json.JSONDecodeError):
        return []


def filter_alerts(alerts, severity=None):
    """Filter alerts by severity."""

    if not isinstance(alerts, list):
        return []

    results = []

    for alert in alerts:
        if not isinstance(alert, dict):
            continue

        if severity:
            if str(alert.get("severity", "")).lower() != severity.lower():
                continue

        results.append(validate_alert(alert))

    return results


def search_alert_history(
    search_text=None,
    severity=None,
    document_name=None,
    history_directory=None
):
    """Search saved alerts by keyword, severity, or document name."""

    directory = (
        Path(history_directory)
        if history_directory is not None
        else get_history_directory()
    )

    if not directory.exists() or not directory.is_dir():
        return []

    results = []

    for file_path in directory.glob("SENTINEL_ALERT_HISTORY_*.json"):

        try:
            if file_path.is_symlink() or not file_path.is_file():
                continue

            with file_path.open("r", encoding="utf-8") as file:
                data = json.load(file)

            if isinstance(data, dict):
                alerts = data.get("alerts", [])
            elif isinstance(data, list):
                alerts = data
            else:
                continue

            if not isinstance(alerts, list):
                continue

            for alert in alerts:
                if not isinstance(alert, dict):
                    continue

                if severity and str(
                    alert.get("severity", "")
                ).lower() != severity.lower():
                    continue

                if document_name and document_name.lower() not in str(
                    alert.get("document_name", "")
                ).lower():
                    continue

                searchable_text = " ".join([
                    str(alert.get("alert_type", "")),
                    str(alert.get("document_name", "")),
                    str(alert.get("description", "")),
                    str(alert.get("recommendation", ""))
                ]).lower()

                if search_text and search_text.lower() not in searchable_text:
                    continue

                results.append(validate_alert(alert))

        except (OSError, ValueError, json.JSONDecodeError):
            continue

    return results


def main():
    print("\nSENTINEL AI - ALERT HISTORY MANAGER")
    print("=" * 45)

    keyword = input("Search keyword (Enter to skip): ").strip()
    severity = input("Severity (Critical/High/Medium/Low or Enter): ").strip()
    document = input("Document name (Enter to skip): ").strip()

    results = search_alert_history(
        search_text=keyword or None,
        severity=severity or None,
        document_name=document or None,
    )

    print(f"\nMatching Alerts: {len(results)}")

    for alert in results:
        print("-" * 35)
        print("Type:", alert.get("alert_type", "Unknown"))
        print("Severity:", alert.get("severity", "Unknown"))
        print("Document:", alert.get("document_name", "Unknown"))
        print("Description:", alert.get("description", ""))


if __name__ == "__main__":
    main()
