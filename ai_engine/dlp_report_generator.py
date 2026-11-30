
"""
SENTINEL AI - DLP Security Report Generator
Generates privacy-safe JSON reports for DLP analysis.
"""

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ai_engine.advanced_security_analyzer import (
    analyze_advanced_document
)


PROJECT_ROOT = Path(__file__).resolve().parent.parent
REPORT_DIR = PROJECT_ROOT / "reports"


def safe_filename(report_id):
    """Validate report ID before creating a file."""
    if not report_id or not all(
        char in "0123456789abcdef" for char in report_id
    ):
        raise ValueError("Invalid report ID.")

    return f"SENTINEL_DLP_{report_id}.json"


def sanitize_violation(violation):
    """Keep safe metadata and exclude sensitive values."""

    allowed_fields = (
        "type",
        "category",
        "classification",
        "priority",
        "severity",
        "policy",
        "action_required",
        "recommendation"
    )

    return {
        key: violation[key]
        for key in allowed_fields
        if key in violation
        and isinstance(
            violation[key],
            (str, int, float, bool, type(None))
        )
    }


def build_dlp_report(analysis):
    """Build a privacy-safe DLP report."""

    if not isinstance(analysis, dict):
        raise TypeError("Analysis must be a dictionary.")

    dlp = analysis.get("dlp_classification", {})

    if not isinstance(dlp, dict):
        raise ValueError("DLP classification data is missing.")

    report_id = uuid.uuid4().hex

    violations = dlp.get("policy_violations", [])
    if not isinstance(violations, list):
        violations = []

    category_summary = dlp.get("category_summary", {})
    if not isinstance(category_summary, dict):
        category_summary = {}

    handling_rules = dlp.get("handling_rules", [])
    if not isinstance(handling_rules, list):
        handling_rules = []

    overview = analysis.get("security_overview", {})

    return {
        "report_metadata": {
            "report_id": report_id,
            "system": "SENTINEL AI",
            "report_type": "Data Loss Prevention",
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "privacy_safe": True
        },

        "document_classification": {
            "level": dlp.get(
                "document_classification", "Unknown"
            ),
            "classification_score": dlp.get(
                "classification_score", 0
            ),
            "total_findings": dlp.get(
                "total_findings", 0
            )
        },

        "category_summary": category_summary,

        "policy_analysis": {
            "total_violations": len(violations),
            "violations": [
                sanitize_violation(item)
                for item in violations
                if isinstance(item, dict)
            ]
        },

        "handling_rules": [
            str(rule)[:500]
            for rule in handling_rules
        ],

        "security_overview": {
            "classification": overview.get(
                "document_classification", "Unknown"
            ),
            "total_findings": overview.get(
                "total_findings", 0
            ),
            "dlp_policy_violations": overview.get(
                "dlp_policy_violations", 0
            )
        }
    }


def save_dlp_report(report):
    """Save report using a unique filename."""

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report_id = report.get(
        "report_metadata", {}
    ).get("report_id", "")

    filename = safe_filename(report_id)
    report_path = REPORT_DIR / filename

    with report_path.open(
        "x",
        encoding="utf-8"
    ) as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    return report_path


def generate_dlp_report(text):
    """Run analysis and generate a DLP JSON report."""

    analysis = analyze_advanced_document(text)

    report = build_dlp_report(analysis)

    path = save_dlp_report(report)

    return {
        "status": "success",
        "report_id": report["report_metadata"]["report_id"],
        "report_path": str(path),
        "classification": report[
            "document_classification"
        ]["level"],
        "total_violations": report[
            "policy_analysis"
        ]["total_violations"]
    }


if __name__ == "__main__":

    sample_text = """
    Employee Security Record

    CNIC: 35202-1234567-1
    Email: employee@example.com
    Password: MySecretPassword123
    Credit Card: 4111111111111111
    """

    try:
        result = generate_dlp_report(sample_text)

        print("\nSENTINEL AI - DLP REPORT GENERATED")
        print("=" * 45)

        for key, value in result.items():
            print(f"{key}: {value}")

    except Exception as error:
        print("DLP Report Generation Failed:", error)
