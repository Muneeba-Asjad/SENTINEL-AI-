
"""
SENTINEL AI - Incident Lifecycle Manager

Tracks security incident status and maintains a safe status history.
This module does not automatically contain or resolve incidents.
"""

import json
import uuid
from pathlib import Path
from datetime import datetime, timezone


VALID_STATUSES = {
    "Open",
    "Investigating",
    "Contained",
    "Resolved"
}

ALLOWED_TRANSITIONS = {
    "Open": {"Investigating"},
    "Investigating": {"Contained"},
    "Contained": {"Resolved"},
    "Resolved": set()
}


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def safe_text(value, default="Unknown", limit=150):
    if not isinstance(value, str):
        return default

    value = value.strip()

    if not value:
        return default

    return value[:limit]


def create_incident(incident_id=None, document_name=None, severity="Medium"):
    """Create a new incident with Open status."""

    incident_id = safe_text(
        incident_id or f"INC-{uuid.uuid4().hex[:8].upper()}"
    )

    document_name = safe_text(document_name)

    if not isinstance(severity, str):
        severity = "Medium"

    severity = severity.strip().capitalize()

    if severity not in {"Critical", "High", "Medium", "Low"}:
        severity = "Medium"

    timestamp = current_timestamp()

    return {
        "incident_id": incident_id,
        "document_name": document_name,
        "severity": severity,
        "status": "Open",
        "created_at": timestamp,
        "updated_at": timestamp,
        "status_history": [
            {
                "status": "Open",
                "timestamp": timestamp,
                "note": "Incident created."
            }
        ],
        "privacy_safe": True
    }


def validate_incident(incident):
    """Validate an incident record."""

    if not isinstance(incident, dict):
        raise ValueError("Incident must be a dictionary.")

    if not incident.get("incident_id"):
        raise ValueError("Incident ID is required.")

    if incident.get("status") not in VALID_STATUSES:
        raise ValueError("Invalid incident status.")

    if not isinstance(incident.get("status_history"), list):
        raise ValueError("Invalid status history.")

    return True


def update_incident_status(incident, new_status, note=""):
    """Move an incident to its next valid lifecycle status."""

    validate_incident(incident)

    if not isinstance(new_status, str):
        raise ValueError("Status must be a string.")

    new_status = new_status.strip().capitalize()

    if new_status not in VALID_STATUSES:
        raise ValueError("Unsupported incident status.")

    current_status = incident["status"]

    if new_status == current_status:
        raise ValueError("Incident already has this status.")

    if new_status not in ALLOWED_TRANSITIONS[current_status]:
        raise ValueError(
            f"Invalid transition: {current_status} to {new_status}"
        )

    if not isinstance(note, str):
        note = ""

    updated = dict(incident)
    updated["status_history"] = list(incident["status_history"])

    timestamp = current_timestamp()

    updated["status"] = new_status
    updated["updated_at"] = timestamp

    updated["status_history"].append({
        "status": new_status,
        "timestamp": timestamp,
        "note": safe_text(note, "Status updated.", 250)
    })

    updated["privacy_safe"] = True

    return updated


def get_incident_summary(incidents):
    """Generate lifecycle statistics."""

    if not isinstance(incidents, list):
        raise ValueError("Incidents must be a list.")

    summary = {
        "total_incidents": len(incidents),
        "Open": 0,
        "Investigating": 0,
        "Contained": 0,
        "Resolved": 0
    }

    for incident in incidents:
        validate_incident(incident)
        summary[incident["status"]] += 1

    summary["privacy_safe"] = True

    return summary


def save_incident_history(incidents, output_directory=None):
    """Save sanitized incident lifecycle records as JSON."""

    if not isinstance(incidents, list):
        raise ValueError("Incidents must be a list.")

    if output_directory is None:
        output_directory = Path("reports") / "incident_history"
    else:
        output_directory = Path(output_directory)

    if output_directory.is_symlink():
        raise ValueError("Symbolic-link directories are not allowed.")

    output_directory.mkdir(parents=True, exist_ok=True)

    safe_incidents = []

    for incident in incidents:
        validate_incident(incident)

        safe_incidents.append({
            "incident_id": safe_text(incident["incident_id"]),
            "document_name": safe_text(incident.get("document_name")),
            "severity": safe_text(incident.get("severity")),
            "status": incident["status"],
            "created_at": safe_text(incident.get("created_at")),
            "updated_at": safe_text(incident.get("updated_at")),
            "status_history": [
                {
                    "status": item.get("status"),
                    "timestamp": item.get("timestamp"),
                    "note": safe_text(item.get("note"), "", 250)
                }
                for item in incident["status_history"]
                if isinstance(item, dict)
            ]
        })

    file_name = (
        f"SENTINEL_INCIDENTS_{uuid.uuid4().hex}.json"
    )

    file_path = output_directory / file_name

    with file_path.open("x", encoding="utf-8") as file:
        json.dump(
            {
                "generated_at": current_timestamp(),
                "total_incidents": len(safe_incidents),
                "incidents": safe_incidents,
                "privacy_safe": True
            },
            file,
            indent=4
        )

    return str(file_path)


def print_incident_lifecycle(incidents):
    """Print current incident statuses."""

    summary = get_incident_summary(incidents)

    print("\nSENTINEL AI - INCIDENT LIFECYCLE")
    print("=" * 45)

    for key, value in summary.items():
        if key not in {"total_incidents", "privacy_safe"}:
            print(f"{key}: {value}")

    print("Total Incidents:", summary["total_incidents"])

    for incident in incidents:
        print("\nIncident:", incident["incident_id"])
        print("Document:", incident["document_name"])
        print("Severity:", incident["severity"])
        print("Current Status:", incident["status"])

        print("Status History:")

        for item in incident["status_history"]:
            print(
                f'  {item["status"]} - {item["timestamp"]}'
            )

    print("\nPrivacy Safe:", summary["privacy_safe"])


def main():
    incident = create_incident(
        "INC-001",
        "employee_records.pdf",
        "Critical"
    )

    incident = update_incident_status(
        incident,
        "Investigating",
        "Security team reviewing the incident."
    )

    incident = update_incident_status(
        incident,
        "Contained",
        "Access restrictions reviewed and applied."
    )

    incident = update_incident_status(
        incident,
        "Resolved",
        "Incident response completed after review."
    )

    incidents = [incident]

    print_incident_lifecycle(incidents)

    saved_path = save_incident_history(incidents)
    print("\nIncident History Saved:", saved_path)


if __name__ == "__main__":
    main()
