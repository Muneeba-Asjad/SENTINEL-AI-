
"""
SENTINEL AI - Security Configuration Engine
Centralized security settings and validation.
"""

import os
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

SECURITY_CONFIG = {
    "MAX_FILE_SIZE_MB": 25,
    "ALLOWED_EXTENSIONS": [".pdf", ".docx", ".txt"],
    "MAX_TEXT_LENGTH": 5_000_000,
    "MIN_PASSWORD_LENGTH": 12,
    "MASK_SENSITIVE_DATA": True,
    "REMOVE_RAW_VALUES_FROM_REPORTS": True,
    "ENABLE_AUDIT_LOGGING": True,
    "REPORT_DIRECTORY": "reports"
}


def validate_security_config(config=None):
    """Validate security configuration values."""

    config = config or SECURITY_CONFIG
    errors = []
    warnings = []

    required = [
        "MAX_FILE_SIZE_MB",
        "ALLOWED_EXTENSIONS",
        "MAX_TEXT_LENGTH",
        "MIN_PASSWORD_LENGTH",
        "MASK_SENSITIVE_DATA",
        "REMOVE_RAW_VALUES_FROM_REPORTS",
        "ENABLE_AUDIT_LOGGING",
        "REPORT_DIRECTORY"
    ]

    for key in required:
        if key not in config:
            errors.append(f"Missing configuration: {key}")

    if errors:
        return {
            "valid": False,
            "errors": errors,
            "warnings": warnings
        }

    if not isinstance(config["MAX_FILE_SIZE_MB"], int) or config["MAX_FILE_SIZE_MB"] <= 0:
        errors.append("MAX_FILE_SIZE_MB must be a positive integer.")

    if not isinstance(config["MAX_TEXT_LENGTH"], int) or config["MAX_TEXT_LENGTH"] <= 0:
        errors.append("MAX_TEXT_LENGTH must be a positive integer.")

    if not isinstance(config["MIN_PASSWORD_LENGTH"], int) or config["MIN_PASSWORD_LENGTH"] < 8:
        errors.append("MIN_PASSWORD_LENGTH must be at least 8.")

    extensions = config["ALLOWED_EXTENSIONS"]

    if not isinstance(extensions, list) or not extensions:
        errors.append("ALLOWED_EXTENSIONS must be a non-empty list.")
    elif any(
        not isinstance(ext, str)
        or not ext.startswith(".")
        or "/" in ext
        or "\\" in ext
        for ext in extensions
    ):
        errors.append("Invalid file extension configuration.")

    for key in (
        "MASK_SENSITIVE_DATA",
        "REMOVE_RAW_VALUES_FROM_REPORTS",
        "ENABLE_AUDIT_LOGGING"
    ):
        if not isinstance(config[key], bool):
            errors.append(f"{key} must be True or False.")

    if config["MASK_SENSITIVE_DATA"] is False:
        warnings.append("Sensitive data masking is disabled.")

    if config["REMOVE_RAW_VALUES_FROM_REPORTS"] is False:
        warnings.append("Reports may expose sensitive information.")

    if not isinstance(config["REPORT_DIRECTORY"], str) or not config["REPORT_DIRECTORY"].strip():
        errors.append("REPORT_DIRECTORY must be a valid directory name.")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings
    }


def validate_file(file_path):
    """Check file extension, existence and size."""

    path = Path(file_path)

    if not path.exists() or not path.is_file():
        return {"valid": False, "reason": "File does not exist."}

    if path.suffix.lower() not in SECURITY_CONFIG["ALLOWED_EXTENSIONS"]:
        return {"valid": False, "reason": "File type is not allowed."}

    size_mb = path.stat().st_size / (1024 * 1024)

    if size_mb > SECURITY_CONFIG["MAX_FILE_SIZE_MB"]:
        return {"valid": False, "reason": "File exceeds maximum size."}

    return {
        "valid": True,
        "file_size_mb": round(size_mb, 3),
        "extension": path.suffix.lower()
    }


def validate_text_input(text):
    """Validate extracted document text before analysis."""

    if not isinstance(text, str):
        return {"valid": False, "reason": "Input must be text."}

    if not text.strip():
        return {"valid": False, "reason": "Document text is empty."}

    if len(text) > SECURITY_CONFIG["MAX_TEXT_LENGTH"]:
        return {"valid": False, "reason": "Text exceeds maximum length."}

    return {
        "valid": True,
        "character_count": len(text)
    }


def get_security_configuration():
    """Return a safe configuration summary."""

    validation = validate_security_config()

    return {
        "configuration_valid": validation["valid"],
        "maximum_file_size_mb": SECURITY_CONFIG["MAX_FILE_SIZE_MB"],
        "allowed_extensions": SECURITY_CONFIG["ALLOWED_EXTENSIONS"],
        "maximum_text_length": SECURITY_CONFIG["MAX_TEXT_LENGTH"],
        "masking_enabled": SECURITY_CONFIG["MASK_SENSITIVE_DATA"],
        "privacy_safe_reports": SECURITY_CONFIG[
            "REMOVE_RAW_VALUES_FROM_REPORTS"
        ],
        "audit_logging_enabled": SECURITY_CONFIG[
            "ENABLE_AUDIT_LOGGING"
        ],
        "validation_errors": validation["errors"],
        "warnings": validation["warnings"]
    }


if __name__ == "__main__":

    print("\nSENTINEL AI - SECURITY CONFIGURATION")
    print("=" * 45)

    result = get_security_configuration()

    for key, value in result.items():
        print(f"{key}: {value}")

    sample = validate_text_input(
        "SENTINEL AI security configuration test."
    )

    print("\nTEXT VALIDATION:", sample)
