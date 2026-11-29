
"""
SENTINEL AI - Advanced Consolidated Report Generator

Generates privacy-conscious JSON reports using the
advanced security analysis pipeline.
"""

import json
import os
import uuid
from datetime import datetime, timezone


from ai_engine.advanced_security_analyzer import (
    analyze_advanced_document
)


def safe_filename(value):
    """Create a safe filename from a document name."""

    value = str(value or "document")

    cleaned = "".join(
        char if char.isalnum() or char in "-_"
        else "_"
        for char in value
    )

    return cleaned.strip("_")[:60] or "document"


def safe_finding(finding):
    """Remove original sensitive values from findings."""

    allowed_fields = [
        "type",
        "category",
        "severity",
        "confidence",
        "risk_score",
        "start",
        "end",
        "line",
        "column"
    ]

    return {
        key: finding[key]
        for key in allowed_fields
        if key in finding
        and isinstance(
            finding[key],
            (str, int, float, bool, type(None))
        )
    }


def safe_risk_summary(risk):
    """Keep only safe summary fields from risk results."""

    if not isinstance(risk, dict):
        return {}

    allowed_fields = [
        "score",
        "risk_score",
        "level",
        "risk_level",
        "severity",
        "total_findings",
        "total_categories"
    ]

    return {
        key: risk[key]
        for key in allowed_fields
        if key in risk
        and isinstance(
            risk[key],
            (str, int, float, bool, type(None))
        )
    }


def build_advanced_report(
    text,
    document_name="document"
):
    """Build a consolidated privacy-conscious report."""

    analysis = analyze_advanced_document(text)

    base = analysis.get("existing_ai_analysis", {})

    findings = base.get("findings", [])

    if not isinstance(findings, list):
        findings = []

    document_risk = analysis.get(
        "document_analysis", {}
    ).get("standard_risk", {})

    advanced_risk = analysis.get(
        "document_analysis", {}
    ).get("advanced_risk", {})

    exposure = analysis.get("exposure_analysis", {})
    threat = analysis.get("threat_intelligence", {})
    context = analysis.get("context_analysis", {})

    safe_alerts = []

    for alert in exposure.get("alerts", []):

        safe_alerts.append({
            "alert_type": alert.get("alert_type"),
            "severity": alert.get("severity"),
            "score": alert.get("score"),
            "line": alert.get("line"),
            "detected_types": alert.get("detected_types", []),
            "reason": alert.get("reason"),
            "recommendation": alert.get("recommendation")
        })

    safe_threats = []

    for item in threat.get("threats", []):

        safe_threats.append({
            "finding_type": item.get("finding_type"),
            "severity": item.get("severity"),
            "score": item.get("score"),
            "classification": item.get("classification"),
            "action": item.get("action")
        })

    safe_context = []

    for item in context.get("results", []):

        safe_context.append({
            "finding_type": item.get("finding_type"),
            "start": item.get("start"),
            "end": item.get("end"),
            "context_categories": item.get(
                "context_categories", []
            ),
            "context_priority": item.get(
                "context_priority"
            ),
            "matched_keywords": item.get(
                "matched_keywords", []
            )
        })

    report = {
        "report_metadata": {
            "report_id": uuid.uuid4().hex,
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "system": "SENTINEL AI",
            "report_type": "Advanced Security Analysis",
            "document_name": safe_filename(document_name),
            "privacy": {
                "original_sensitive_values_included": False,
                "sensitive_values_removed_from_findings": True
            }
        },

        "document_summary": {
            "document_length": len(text),
            "total_findings": len(findings),
            "standard_risk": safe_risk_summary(
                document_risk
            ),
            "advanced_risk": safe_risk_summary(
                advanced_risk
            )
        },

        "detection_results": [
            safe_finding(item)
            for item in findings
            if isinstance(item, dict)
        ],

        "exposure_analysis": {
            "total_alerts": exposure.get(
                "total_alerts", 0
            ),
            "overall_score": exposure.get(
                "overall_score", 0
            ),
            "overall_severity": exposure.get(
                "overall_severity", "Low"
            ),
            "alerts": safe_alerts
        },

        "threat_intelligence": {
            "total_threats": threat.get(
                "total_threats", 0
            ),
            "threat_score": threat.get(
                "threat_score", 0
            ),
            "threat_level": threat.get(
                "threat_level", "Low"
            ),
            "threats": safe_threats,
            "recommendations": threat.get(
                "recommendations", []
            )
        },

        "context_analysis": {
            "total_findings_analyzed": context.get(
                "total_findings_analyzed", 0
            ),
            "findings_with_context": context.get(
                "findings_with_context", 0
            ),
            "category_summary": context.get(
                "context_category_summary", {}
            ),
            "results": safe_context
        },

        "security_overview": analysis.get(
            "security_overview", {}
        )
    }

    return report


def save_advanced_report(
    report,
    output_dir="reports"
):
    """Save the report as a new JSON file."""

    if not isinstance(report, dict):
        raise TypeError("Report must be a dictionary.")

    os.makedirs(output_dir, exist_ok=True)

    report_id = report.get(
        "report_metadata", {}
    ).get("report_id")

    if not isinstance(report_id, str):
        raise ValueError("Invalid report ID.")

    if not report_id.isalnum():
        raise ValueError("Unsafe report ID.")

    filename = f"SENTINEL_ADVANCED_{report_id}.json"

    output_path = os.path.join(
        output_dir,
        filename
    )

    with open(
        output_path,
        "x",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    return output_path


def generate_advanced_report(
    text,
    document_name="document",
    output_dir="reports"
):
    """Generate and save a consolidated security report."""

    report = build_advanced_report(
        text,
        document_name
    )

    path = save_advanced_report(
        report,
        output_dir
    )

    return {
        "status": "success",
        "report_id": report["report_metadata"]["report_id"],
        "report_path": path,
        "total_findings": report["document_summary"]["total_findings"],
        "exposure_alerts": report["exposure_analysis"]["total_alerts"],
        "threat_level": report["threat_intelligence"]["threat_level"]
    }


if __name__ == "__main__":

    sample_text = """
    Employee Security Record

    CNIC: 35202-1234567-1
    Email: employee@example.com
    Password: MySecretPassword123
    Credit Card: 4111111111111111
    Server IP: 192.168.1.10
    """

    try:

        result = generate_advanced_report(
            sample_text,
            document_name="employee_security_record"
        )

        print("\nSENTINEL AI - ADVANCED REPORT GENERATED")
        print("=" * 50)

        for key, value in result.items():
            print(f"{key}: {value}")

    except Exception as error:

        print("\nAdvanced Report Generation Failed!")
        print("Error:", error)
