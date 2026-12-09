import json
import logging
from datetime import datetime, timezone
from pathlib import Path

_SENSITIVE_KEYS = {"password", "token", "api_key", "secret", "authorization"}


def _safe_details(details: dict) -> dict:
    safe = {}
    for key, value in (details or {}).items():
        if key.lower() in _SENSITIVE_KEYS:
            safe[key] = "[REDACTED]"
        else:
            safe[key] = value
    return safe


def write_audit_event(
    user: str, action: str, file_name: str = "", status: str = "success",
    details: dict | None = None, log_file: str = "reports/audit_logs/security_audit.jsonl"
) -> dict:
    """Append one JSON-lines audit event; do not log document contents or credentials."""
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user": user,
        "action": action,
        "file": Path(file_name).name if file_name else "",
        "status": status,
        "details": _safe_details(details or {}),
    }
    path = Path(log_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as output:
        output.write(json.dumps(event, ensure_ascii=False) + "\n")
    return event


def configure_security_logger() -> logging.Logger:
    logger = logging.getLogger("sentinel.security")
    logger.setLevel(logging.INFO)
    return logger
