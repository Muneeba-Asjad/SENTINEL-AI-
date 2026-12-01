
"""
SENTINEL AI - Security Audit Trail

Maintains privacy-safe records of security-related activities.
Never stores raw passwords, API keys, CNICs or other sensitive values.
"""

import json
import uuid
from pathlib import Path
from datetime import datetime, timezone


ALLOWED_EVENTS = {
    "DOCUMENT_ANALYSIS_STARTED",
    "DOCUMENT_ANALYSIS_COMPLETED",
    "SENSITIVE_DATA_DETECTED",
    "INCIDENT_CREATED",
    "INCIDENT_STATUS_UPDATED",
    "SECURITY_REPORT_GENERATED",
    "ACCESS_RESTRICTED",
    "SECURITY_CONFIGURATION_UPDATED"
}

ALLOWED_SEVERITIES = {
    "INFO",
    "WARNING",
    "HIGH",
    "CRITICAL"
}


def timestamp_now():
    return datetime.now(timezone.utc).isoformat()


def safe_text(value, default="Unknown", limit=150):
    if not isinstance(value, str):
        return default

    value = value.strip()

    if not value:
        return default

    return value[:limit]


def create_audit_event(
    event_type,
    description,
    severity="INFO",
    actor="SYSTEM",
    document_name=None
):
    """Create a sanitized audit event."""

    if not isinstance(event_type, str):
        raise ValueError("Event type must be a string.")

    event_type = event_type.strip().upper()

    if event_type not in ALLOWED_EVENTS:
        raise ValueError("Unsupported audit event type.")

    if not isinstance(severity, str):
        raise ValueError("Severity must be a string.")

    severity = severity.strip().upper()

    if severity not in ALLOWED_SEVERITIES:
        raise ValueError("Unsupported audit severity.")

    if not isinstance(description, str) or not description.strip():
        raise ValueError("Description is required.")

    return {
        "event_id": str(uuid.uuid4()),
        "event_type": event_type,
        "description": safe_text(description, limit=250),
        "severity": severity,
        "actor": safe_text(actor),
        "document_name": safe_text(
            document_name,
            default="Not Applicable"
        ),
        "timestamp": timestamp_now(),
        "privacy_safe": True
    }


def validate_audit_event(event):
    """Validate an audit event before saving."""

    if not isinstance(event, dict):
        raise ValueError("Audit event must be a dictionary.")

    if event.get("event_type") not in ALLOWED_EVENTS:
        raise ValueError("Invalid audit event type.")

    if event.get("severity") not in ALLOWED_SEVERITIES:
        raise ValueError("Invalid audit severity.")

    if not event.get("event_id"):
        raise ValueError("Event ID is required.")

    if not event.get("timestamp"):
        raise ValueError("Timestamp is required.")

    if not event.get("description"):
        raise ValueError("Description is required.")

    return True


def record_audit_event(
    event_type,
    description,
    severity="INFO",
    actor="SYSTEM",
    document_name=None,
    audit_directory=None
):
    """Save one audit event to a unique JSON file."""

    event = create_audit_event(
        event_type,
        description,
        severity,
        actor,
        document_name
    )

    validate_audit_event(event)

    if audit_directory is None:
        audit_directory = Path("reports") / "audit_logs"
    else:
        audit_directory = Path(audit_directory)

    if audit_directory.is_symlink():
        raise ValueError("Symbolic-link directory is not allowed.")

    audit_directory.mkdir(parents=True, exist_ok=True)

    file_path = audit_directory / (
        f"SENTINEL_AUDIT_{event['event_id']}.json"
    )

    with file_path.open("x", encoding="utf-8") as file:
        json.dump(event, file, indent=4)

    return {
        "success": True,
        "event_id": event["event_id"],
        "event_type": event["event_type"],
        "file_path": str(file_path)
    }


def load_audit_events(audit_directory=None):
    """Load and validate audit events from JSON files."""

    if audit_directory is None:
        audit_directory = Path("reports") / "audit_logs"
    else:
        audit_directory = Path(audit_directory)

    if audit_directory.is_symlink():
        raise ValueError("Symbolic-link directory is not allowed.")

    if not audit_directory.exists():
        return []

    if not audit_directory.is_dir():
        raise ValueError("Audit path must be a directory.")

    events = []

    for file_path in audit_directory.glob("SENTINEL_AUDIT_*.json"):

        if file_path.is_symlink() or not file_path.is_file():
            continue

        try:
            with file_path.open(
                "r",
                encoding="utf-8"
            ) as file:
                event = json.load(file)

            validate_audit_event(event)

            safe_event = {
                "event_id": safe_text(event["event_id"]),
                "event_type": event["event_type"],
                "description": safe_text(event["description"]),
                "severity": event["severity"],
                "actor": safe_text(event.get("actor")),
                "document_name": safe_text(
                    event.get("document_name")
                ),
                "timestamp": safe_text(event["timestamp"]),
                "privacy_safe": True
            }

            events.append(safe_event)

        except (OSError, ValueError, json.JSONDecodeError):
            continue

    events.sort(
        key=lambda item: item["timestamp"],
        reverse=True
    )

    return events


def filter_audit_events(
    events,
    event_type=None,
    severity=None
):
    """Filter audit events by type and severity."""

    if not isinstance(events, list):
        raise ValueError("Events must be a list.")

    filtered = []

    for event in events:
        validate_audit_event(event)

        if event_type:
            if event["event_type"] != event_type.strip().upper():
                continue

        if severity:
            if event["severity"] != severity.strip().upper():
                continue

        filtered.append({
            "event_id": safe_text(event["event_id"]),
            "event_type": event["event_type"],
            "description": safe_text(event["description"]),
            "severity": event["severity"],
            "actor": safe_text(event.get("actor")),
            "document_name": safe_text(
                event.get("document_name")
            ),
            "timestamp": safe_text(event["timestamp"]),
            "privacy_safe": True
        })

    return filtered


def build_audit_summary(events):
    """Generate audit statistics."""

    if not isinstance(events, list):
        raise ValueError("Events must be a list.")

    summary = {
        "total_events": len(events),
        "events_by_severity": {
            severity: 0
            for severity in ALLOWED_SEVERITIES
        },
        "events_by_type": {},
        "privacy_safe": True
    }

    for event in events:
        validate_audit_event(event)

        severity = event["severity"]
        event_type = event["event_type"]

        summary["events_by_severity"][severity] += 1

        summary["events_by_type"][event_type] = (
            summary["events_by_type"].get(event_type, 0) + 1
        )

    return summary


def print_audit_report(events):
    """Display audit trail summary."""

    summary = build_audit_summary(events)

    print("\nSENTINEL AI - SECURITY AUDIT TRAIL")
    print("=" * 50)

    print("Total Events:", summary["total_events"])

    print("\nEVENTS BY SEVERITY")

    for severity, count in summary["events_by_severity"].items():
        print(f"{severity}: {count}")

    print("\nAUDIT RECORDS")

    for event in events:
        print("\nEvent ID:", event["event_id"])
        print("Type:", event["event_type"])
        print("Severity:", event["severity"])
        print("Description:", event["description"])
        print("Timestamp:", event["timestamp"])

    print("\nPrivacy Safe:", summary["privacy_safe"])


def main():
    """Demonstrate audit event creation and retrieval."""

    record_audit_event(
        "DOCUMENT_ANALYSIS_STARTED",
        "Document analysis process started.",
        actor="SENTINEL_AI",
        document_name="employee_records.pdf"
    )

    record_audit_event(
        "SENSITIVE_DATA_DETECTED",
        "Sensitive information detected during document analysis.",
        severity="HIGH",
        actor="AI_ENGINE",
        document_name="employee_records.pdf"
    )

    events = load_audit_events()

    print_audit_report(events)


if __name__ == "__main__":
    main()
