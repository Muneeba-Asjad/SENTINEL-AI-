
"""
SENTINEL AI - Batch Security Report Generator

Features:
1. Consolidated batch security reports
2. Risk distribution and statistics
3. Investigation priority ranking
4. Privacy-safe document summaries
5. Unique JSON report files
"""

import json
import uuid
import logging
import re

from pathlib import Path
from datetime import datetime, timezone

from ai_engine.batch_document_pipeline import (
    process_document_batch
)


logger = logging.getLogger(__name__)

REPORT_DIRECTORY = Path("reports")


def safe_document_name(filename):
    """Sanitize document filename."""

    filename = Path(str(filename)).name

    filename = re.sub(
        r"[^a-zA-Z0-9_.-]",
        "_",
        filename
    )

    return filename[:100] or "document"


def build_batch_report(batch_result):
    """Build a privacy-safe consolidated batch report."""

    if not isinstance(batch_result, dict):
        raise TypeError("Batch result must be a dictionary.")

    if batch_result.get("status") != "completed":
        raise ValueError("Batch processing is not completed.")

    results = batch_result.get("results", [])

    if not isinstance(results, list):
        raise ValueError("Invalid batch results.")

    safe_documents = []

    for item in results:

        if not isinstance(item, dict):
            continue

        safe_documents.append({
            "document_name": safe_document_name(
                item.get("document_name", "document")
            ),
            "status": item.get("status", "unknown"),
            "risk_score": item.get("risk_score"),
            "risk_level": item.get("risk_level"),
            "reports_generated": sorted(
                item.get("reports", {}).keys()
            ),
            "error_type": (
                "ProcessingError"
                if item.get("status") != "success"
                else None
            )
        })

    prioritized = []

    for item in batch_result.get(
        "prioritized_documents", []
    ):

        if not isinstance(item, dict):
            continue

        prioritized.append({
            "document_name": safe_document_name(
                item.get("document_name", "document")
            ),
            "priority": item.get("investigation_priority"),
            "priority_level": item.get("priority_level"),
            "risk_score": item.get("risk_score"),
            "risk_level": item.get("risk_level")
        })

    report_id = str(uuid.uuid4())

    return {
        "report_metadata": {
            "report_id": report_id,
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "system": "SENTINEL AI",
            "report_type": "Batch Security Assessment",
            "privacy_safe": True
        },

        "batch_overview": {
            "total_documents": batch_result.get(
                "total_documents", 0
            ),
            "successful_documents": batch_result.get(
                "successful_documents", 0
            ),
            "failed_documents": batch_result.get(
                "failed_documents", 0
            )
        },

        "risk_summary": batch_result.get(
            "risk_summary", {}
        ),

        "investigation_priorities": prioritized,

        "document_results": safe_documents
    }


def save_batch_report(
    report,
    output_directory=REPORT_DIRECTORY
):
    """Save batch report as a unique JSON file."""

    if not isinstance(report, dict):
        raise TypeError("Report must be a dictionary.")

    metadata = report.get("report_metadata", {})
    report_id = metadata.get("report_id")

    if not isinstance(report_id, str) or not re.fullmatch(
        r"[a-f0-9-]{36}", report_id
    ):
        raise ValueError("Invalid report ID.")

    output_directory = Path(output_directory)
    output_directory.mkdir(
        parents=True,
        exist_ok=True
    )

    output_path = output_directory / (
        f"SENTINEL_Batch_Report_{report_id}.json"
    )

    with output_path.open(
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


def generate_batch_report(
    folder_path,
    output_directory=REPORT_DIRECTORY,
    masking_strategy="type_specific",
    enable_nlp=True,
    generate_json=True,
    generate_pdf=True
):
    """Run batch scanning and export its consolidated report."""

    batch_result = process_document_batch(
        folder_path,
        masking_strategy=masking_strategy,
        enable_nlp=enable_nlp,
        generate_json=generate_json,
        generate_pdf=generate_pdf
    )

    report = build_batch_report(batch_result)

    report_path = save_batch_report(
        report,
        output_directory=output_directory
    )

    return {
        "status": "success",
        "report_id": report["report_metadata"]["report_id"],
        "report_path": str(report_path),
        "total_documents": report["batch_overview"][
            "total_documents"
        ],
        "successful_documents": report["batch_overview"][
            "successful_documents"
        ],
        "failed_documents": report["batch_overview"][
            "failed_documents"
        ],
        "risk_summary": report["risk_summary"]
    }


if __name__ == "__main__":

    folder = input(
        "\nEnter document folder path: "
    ).strip().strip('"')

    try:

        result = generate_batch_report(folder)

        print("\nSENTINEL AI - BATCH REPORT GENERATED")
        print("=" * 50)

        for key, value in result.items():
            print(f"{key}: {value}")

    except Exception as error:

        logger.exception("Batch report generation failed.")

        print("\nBatch Report Failed!")
        print("Error:", error)
