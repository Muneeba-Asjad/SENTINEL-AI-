
"""
SENTINEL AI - Batch CSV Report Exporter

Exports privacy-safe batch security analysis results to CSV.
Raw sensitive values are never included.
"""

import csv
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ai_engine.batch_document_pipeline import process_document_batch
from ai_engine.security_config import SECURITY_CONFIG


def safe_filename(value):
    """Return a safe filename for CSV output."""
    name = Path(str(value)).name
    return "".join(
        char if char.isalnum() or char in "._-" else "_"
        for char in name
    )[:120] or "document"


def prepare_csv_rows(batch_result):
    """Convert batch results into privacy-safe CSV rows."""

    if not isinstance(batch_result, dict):
        raise TypeError("Batch result must be a dictionary.")

    if batch_result.get("status") != "completed":
        raise ValueError("Batch processing was not completed.")

    documents = batch_result.get("results", [])
    rows = []

    for item in documents:
        if not isinstance(item, dict):
            continue

        analysis = item.get("analysis", {})
        if not isinstance(analysis, dict):
            analysis = {}

        risk = analysis.get("advanced_risk", {})
        if not isinstance(risk, dict):
            risk = {}

        findings = analysis.get("findings", [])
        if not isinstance(findings, list):
            findings = []

        risk_score = item.get("risk_score", risk.get("risk_score", 0))
        risk_level = item.get("risk_level", risk.get("risk_level", "Unknown"))

        rows.append({
            "document_name": safe_filename(item.get("file_name", "Unknown")),
            "status": item.get("status", "unknown"),
            "risk_score": risk_score if isinstance(
                risk_score, (int, float)
            ) else 0,
            "risk_level": str(risk_level),
            "total_findings": len(findings),
            "investigation_priority": item.get(
                "investigation_priority", "Not assessed"
            ),
            "report_status": (
                "Generated" if item.get("reports") else "Not generated"
            ),
            "error_type": (
                str(item.get("error_type", ""))
                if item.get("status") == "failed"
                else ""
            )
        })

    return rows


def export_batch_csv(batch_result, output_directory=None):
    """Save batch analysis results as a CSV file."""

    rows = prepare_csv_rows(batch_result)

    if output_directory is None:
        output_directory = SECURITY_CONFIG.get(
            "REPORT_DIRECTORY", "reports"
        )

    output_dir = Path(output_directory)
    output_dir.mkdir(parents=True, exist_ok=True)

    report_id = uuid.uuid4().hex
    output_path = output_dir / f"SENTINEL_BATCH_{report_id}.csv"

    columns = [
        "document_name",
        "status",
        "risk_score",
        "risk_level",
        "total_findings",
        "investigation_priority",
        "report_status",
        "error_type"
    ]

    with output_path.open(
        "x", newline="", encoding="utf-8-sig"
    ) as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=columns,
            extrasaction="ignore"
        )
        writer.writeheader()
        writer.writerows(rows)

    return {
        "status": "success",
        "report_id": report_id,
        "report_path": str(output_path),
        "total_documents": len(rows),
        "successful_documents": sum(
            row["status"] == "completed" for row in rows
        ),
        "failed_documents": sum(
            row["status"] == "failed" for row in rows
        )
    }


def generate_batch_csv(folder_path):
    """Run batch analysis and export its CSV report."""

    batch_result = process_document_batch(folder_path)

    if batch_result.get("status") != "completed":
        raise RuntimeError("Batch document processing failed.")

    return export_batch_csv(batch_result)


def main():
    print("\nSENTINEL AI - BATCH CSV REPORT EXPORTER")
    print("=" * 45)

    folder_path = input("Enter documents folder path: ").strip().strip('"')

    try:
        result = generate_batch_csv(folder_path)

        print("\nCSV REPORT GENERATED")
        print("=" * 45)
        print(f"Report ID: {result['report_id']}")
        print(f"Report Path: {result['report_path']}")
        print(f"Total Documents: {result['total_documents']}")
        print(f"Successful: {result['successful_documents']}")
        print(f"Failed: {result['failed_documents']}")

    except (ValueError, TypeError, OSError, RuntimeError) as error:
        print(f"\nCSV Export Failed: {type(error).__name__}")
        print(f"Error: {error}")


if __name__ == "__main__":
    main()
