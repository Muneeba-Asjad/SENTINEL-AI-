
"""
SENTINEL AI - Batch Document Security Pipeline

Processes multiple documents from one folder
using the existing automated document pipeline.
"""

from pathlib import Path
import logging

from ai_engine.document_pipeline import process_document
from ai_engine.security_config import SECURITY_CONFIG


logger = logging.getLogger(__name__)

MAX_BATCH_FILES = 100


def process_document_batch(
    folder_path,
    masking_strategy="type_specific",
    enable_nlp=True,
    generate_json=True,
    generate_pdf=True
):
    """Process all supported documents in a selected folder."""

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

            if file_path.suffix.lower() not in allowed_extensions:
                continue

            documents.append(file_path)

        except OSError:
            logger.warning("Unable to inspect a folder entry.")
            continue

    if not documents:
        raise ValueError("No supported documents found in this folder.")

    if len(documents) > MAX_BATCH_FILES:
        raise ValueError(
            f"Batch limit exceeded. Maximum allowed: {MAX_BATCH_FILES}"
        )

    results = []

    for index, document in enumerate(documents, start=1):

        print(
            f"\nProcessing document {index}/{len(documents)}: "
            f"{document.name}"
        )

        result = process_document(
            document,
            masking_strategy=masking_strategy,
            enable_nlp=enable_nlp,
            generate_json=generate_json,
            generate_pdf=generate_pdf
        )

        results.append({
            "document_name": document.name,
            "status": result["status"],
            "risk_score": (
                result.get("analysis", {})
                .get("risk_assessment", {})
                .get("advanced", {})
                .get("risk_score")
            ),
            "risk_level": (
                result.get("analysis", {})
                .get("risk_assessment", {})
                .get("advanced", {})
                .get("risk_level")
            ),
            "reports": result.get("reports", {}),
            "error": result.get("error")
        })

    successful = sum(
        item["status"] == "success"
        for item in results
    )

    failed = len(results) - successful

    return {
        "system": "SENTINEL AI",
        "status": "completed",
        "total_documents": len(results),
        "successful_documents": successful,
        "failed_documents": failed,
        "results": results
    }


def print_batch_summary(report):
    """Display a batch processing summary."""

    print("\n" + "=" * 60)
    print("       SENTINEL AI - BATCH SECURITY REPORT")
    print("=" * 60)

    print("Status:", report["status"])
    print("Total Documents:", report["total_documents"])
    print("Successful:", report["successful_documents"])
    print("Failed:", report["failed_documents"])

    print("\nDOCUMENT RESULTS")
    print("-" * 60)

    for item in report["results"]:

        print("\nDocument:", item["document_name"])
        print("Status:", item["status"])

        if item["status"] == "success":
            print("Risk Score:", item["risk_score"])
            print("Risk Level:", item["risk_level"])

            for report_type, path in item["reports"].items():
                print(f"{report_type.upper()} Report:", path)

        else:
            print("Error:", item["error"])

    print("\n" + "=" * 60)
    print("       BATCH PROCESSING COMPLETED")
    print("=" * 60)


def main():

    print("\n==============================================")
    print("       SENTINEL AI BATCH DOCUMENT SCANNER")
    print("==============================================")

    folder_path = input(
        "\nEnter folder path containing documents: "
    ).strip().strip('"')

    try:

        report = process_document_batch(
            folder_path,
            masking_strategy="type_specific",
            enable_nlp=True,
            generate_json=True,
            generate_pdf=True
        )

        print_batch_summary(report)

    except Exception as error:

        print("\nBatch Processing Failed!")
        print("Error:", error)


if __name__ == "__main__":
    main()
