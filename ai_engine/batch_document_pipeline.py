
"""
SENTINEL AI - Batch Document Security Pipeline

Features:
1. Multiple document scanning
2. Individual AI risk assessment
3. JSON and PDF report generation
4. Automatic risk prioritization
5. Batch-level risk statistics
"""

from pathlib import Path
import logging

from ai_engine.document_pipeline import process_document
from ai_engine.security_config import SECURITY_CONFIG


logger = logging.getLogger(__name__)

MAX_BATCH_FILES = 100


def get_risk_priority(score):
    """Convert a risk score into a priority level."""

    if not isinstance(score, (int, float)):
        return "Unknown"

    if score >= 90:
        return "Critical"

    if score >= 70:
        return "High"

    if score >= 40:
        return "Medium"

    return "Low"


def prioritize_documents(results):
    """Sort successfully analyzed documents by risk score."""

    successful = [
        item for item in results
        if item["status"] == "success"
        and isinstance(item.get("risk_score"), (int, float))
    ]

    prioritized = sorted(
        successful,
        key=lambda item: item["risk_score"],
        reverse=True
    )

    for rank, item in enumerate(prioritized, start=1):
        item["investigation_priority"] = rank
        item["priority_level"] = get_risk_priority(
            item["risk_score"]
        )

    return prioritized


def calculate_batch_risk_summary(prioritized):
    """Calculate aggregate risk statistics."""

    if not prioritized:
        return {
            "average_risk_score": 0,
            "highest_risk_score": 0,
            "highest_risk_document": None,
            "critical_documents": 0,
            "high_risk_documents": 0,
            "medium_risk_documents": 0,
            "low_risk_documents": 0
        }

    scores = [
        item["risk_score"]
        for item in prioritized
    ]

    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for item in prioritized:
        level = get_risk_priority(item["risk_score"])
        if level in counts:
            counts[level] += 1

    highest = prioritized[0]

    return {
        "average_risk_score": round(
            sum(scores) / len(scores), 2
        ),
        "highest_risk_score": highest["risk_score"],
        "highest_risk_document": highest["document_name"],
        "critical_documents": counts["Critical"],
        "high_risk_documents": counts["High"],
        "medium_risk_documents": counts["Medium"],
        "low_risk_documents": counts["Low"]
    }


def process_document_batch(
    folder_path,
    masking_strategy="type_specific",
    enable_nlp=True,
    generate_json=True,
    generate_pdf=True
):
    """Scan supported documents and prioritize their security risks."""

    folder = Path(folder_path).expanduser()

    if not folder.exists():
        raise FileNotFoundError("Selected folder does not exist.")

    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("Selected path must be a valid directory.")

    allowed_extensions = {
        extension.lower()
        for extension in SECURITY_CONFIG["ALLOWED_EXTENSIONS"]
    }

    documents = []

    for file_path in sorted(folder.iterdir()):

        try:
            if file_path.is_symlink() or not file_path.is_file():
                continue

            if file_path.suffix.lower() in allowed_extensions:
                documents.append(file_path)

        except OSError:
            logger.warning("Unable to inspect a folder entry.")

    if not documents:
        raise ValueError("No supported documents found.")

    if len(documents) > MAX_BATCH_FILES:
        raise ValueError(
            f"Batch limit exceeded. Maximum: {MAX_BATCH_FILES}"
        )

    results = []

    for index, document in enumerate(documents, start=1):

        print(
            f"\nProcessing {index}/{len(documents)}: "
            f"{document.name}"
        )

        try:
            result = process_document(
                document,
                masking_strategy=masking_strategy,
                enable_nlp=enable_nlp,
                generate_json=generate_json,
                generate_pdf=generate_pdf
            )

            advanced = (
                result.get("analysis", {})
                .get("risk_assessment", {})
                .get("advanced", {})
            )

            results.append({
                "document_name": document.name,
                "status": result["status"],
                "risk_score": advanced.get("risk_score"),
                "risk_level": advanced.get("risk_level"),
                "reports": result.get("reports", {}),
                "error": result.get("error")
            })

        except Exception as error:
            logger.exception(
                "Batch document processing failed."
            )

            results.append({
                "document_name": document.name,
                "status": "failed",
                "risk_score": None,
                "risk_level": None,
                "reports": {},
                "error": str(error)
            })

    successful = sum(
        item["status"] == "success"
        for item in results
    )

    failed = len(results) - successful

    prioritized = prioritize_documents(results)

    risk_summary = calculate_batch_risk_summary(
        prioritized
    )

    return {
        "system": "SENTINEL AI",
        "status": "completed",
        "total_documents": len(results),
        "successful_documents": successful,
        "failed_documents": failed,
        "risk_summary": risk_summary,
        "prioritized_documents": prioritized,
        "results": results
    }


def print_batch_summary(report):
    """Print batch results and investigation priorities."""

    print("\n" + "=" * 60)
    print("       SENTINEL AI - BATCH RISK REPORT")
    print("=" * 60)

    print("Total Documents:", report["total_documents"])
    print("Successful:", report["successful_documents"])
    print("Failed:", report["failed_documents"])

    summary = report["risk_summary"]

    print("\nBATCH RISK OVERVIEW")
    print("-" * 60)

    print("Average Risk:", summary["average_risk_score"])
    print("Highest Risk:", summary["highest_risk_score"])
    print("Highest Risk Document:", summary["highest_risk_document"])

    print("\nRISK DISTRIBUTION")
    print("Critical:", summary["critical_documents"])
    print("High:", summary["high_risk_documents"])
    print("Medium:", summary["medium_risk_documents"])
    print("Low:", summary["low_risk_documents"])

    print("\nINVESTIGATION PRIORITY")
    print("-" * 60)

    for item in report["prioritized_documents"]:
        print(
            f"Priority {item['investigation_priority']}: "
            f"{item['document_name']} | "
            f"Score: {item['risk_score']} | "
            f"Level: {item['priority_level']}"
        )

    print("\n" + "=" * 60)
    print("       BATCH ANALYSIS COMPLETED")
    print("=" * 60)


def main():

    print("\n==============================================")
    print("       SENTINEL AI BATCH RISK ANALYZER")
    print("==============================================")

    folder_path = input(
        "\nEnter folder path: "
    ).strip().strip('"')

    try:
        report = process_document_batch(folder_path)
        print_batch_summary(report)

    except Exception as error:
        print("\nBatch Processing Failed!")
        print("Error:", error)


if __name__ == "__main__":
    main()
