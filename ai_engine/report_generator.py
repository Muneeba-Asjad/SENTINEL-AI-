
"""
SENTINEL AI - Professional Security Report Generator

Features:
1. JSON security reports
2. Unique report IDs
3. Timestamp and document statistics
4. Risk and duplicate summaries
5. Privacy-safe findings
6. Masked document output
7. Secure report directory handling
"""

import json
import uuid
import re

from pathlib import Path
from datetime import datetime, timezone

from ai_engine.integration_manager import analyze_document


REPORT_DIRECTORY = Path("reports")


def sanitize_filename(filename):
    """Remove unsafe characters from a filename."""

    filename = Path(str(filename)).name

    filename = re.sub(
        r"[^a-zA-Z0-9_.-]",
        "_",
        filename
    )

    return filename[:100] or "document"


def create_safe_findings(findings):
    """Remove original sensitive values from report findings."""

    safe_findings = []

    for finding in findings:

        safe_findings.append({
            "type": finding.get("type", "Unknown"),
            "category": finding.get("category", "Unknown"),
            "severity": finding.get("severity", "Unknown"),
            "confidence": finding.get("confidence"),
            "risk_score": finding.get("risk_score"),
            "start": finding.get("start"),
            "end": finding.get("end"),
            "line": finding.get("line"),
            "column": finding.get("column"),
            "masked": True
        })

    return safe_findings


def create_security_report(text, document_name="document",
                           masking_strategy="type_specific"):
    """Analyze a document and create a privacy-safe report."""

    analysis = analyze_document(
        text,
        masking_strategy=masking_strategy
    )

    advanced_risk = analysis["risk_assessment"]["advanced"]
    duplicate_report = analysis["duplicate_analysis"]

    report_id = str(uuid.uuid4())

    report = {
        "report_metadata": {
            "report_id": report_id,
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "system": "SENTINEL AI",
            "version": "1.0",
            "document_name": sanitize_filename(document_name),
            "report_type": "Sensitive Data Security Assessment"
        },

        "document_statistics": analysis["document"],

        "security_overview": {
            "total_findings": analysis["detection"]["total_findings"],
            "risk_score": advanced_risk["risk_score"],
            "risk_level": advanced_risk["risk_level"],
            "average_finding_risk": advanced_risk[
                "average_finding_risk"
            ],
            "highest_finding_risk": advanced_risk[
                "highest_finding_risk"
            ]
        },

        "sensitive_findings": create_safe_findings(
            analysis["detection"]["findings"]
        ),

        "category_statistics": analysis["category_statistics"],

        "duplicate_analysis": {
            "total_duplicate_groups": duplicate_report[
                "total_duplicate_groups"
            ],
            "total_duplicate_occurrences": duplicate_report[
                "total_duplicate_occurrences"
            ],
            "duplicates_by_type": duplicate_report[
                "duplicates_by_type"
            ]
        },

        "nlp_analysis": {
            "total_entities": analysis["nlp_analysis"][
                "total_entities"
            ],
            "entities_by_type": analysis["nlp_analysis"][
                "entities_by_type"
            ]
        },

        "risk_factors": advanced_risk["risk_factors"],

        "recommendations": analysis["recommendations"],

        "masked_document": analysis["masking"]["masked_text"],

        "masking_summary": {
            "total_masked": analysis["masking"]["total_masked"],
            "masked_by_type": analysis["masking"]["masked_by_type"],
            "strategy": analysis["masking"]["strategy"]
        }
    }

    return report


def save_security_report(report, output_directory=REPORT_DIRECTORY):
    """Save report as JSON using a unique report ID."""

    output_directory = Path(output_directory)
    output_directory.mkdir(parents=True, exist_ok=True)

    report_id = report["report_metadata"]["report_id"]

    # Prevent report ID path traversal.
    if not re.fullmatch(r"[a-f0-9-]{36}", report_id):
        raise ValueError("Invalid report ID.")

    output_path = output_directory / (
        f"SENTINEL_Report_{report_id}.json"
    )

    with output_path.open("x", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    return output_path


def generate_and_save_report(text, document_name="document",
                             masking_strategy="type_specific",
                             output_directory=REPORT_DIRECTORY):
    """One-step document analysis and JSON report generation."""

    report = create_security_report(
        text,
        document_name=document_name,
        masking_strategy=masking_strategy
    )

    output_path = save_security_report(
        report,
        output_directory=output_directory
    )

    return {
        "report_id": report["report_metadata"]["report_id"],
        "report_path": str(output_path),
        "risk_score": report["security_overview"]["risk_score"],
        "risk_level": report["security_overview"]["risk_level"],
        "total_findings": report["security_overview"]["total_findings"]
    }


if __name__ == "__main__":

    sample_text = """
    SENTINEL AI SECURITY REPORT TEST

    CNIC: 35202-1234567-1
    Email: test@gmail.com
    Phone: 03001234567
    Password: MySecret123

    """

    result = generate_and_save_report(
        sample_text,
        document_name="security_test_document.txt"
    )

    print("\nSENTINEL AI - REPORT GENERATOR")
    print("=" * 45)

    for key, value in result.items():
        print(f"{key}: {value}")
