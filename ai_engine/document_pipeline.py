
"""
SENTINEL AI - Automatic Document Security Pipeline

Connects document extraction, AI analysis,
sensitive data masking and report generation.
"""

from pathlib import Path
import logging

from ai_engine.document_reader import (
    analyze_document as read_document
)

from ai_engine.integration_manager import (
    analyze_document as analyze_text
)

from ai_engine.report_generator import (
    create_security_report,
    save_security_report
)

from ai_engine.pdf_report_generator import (
    generate_pdf_report
)


logger = logging.getLogger(__name__)


def process_document(
    file_path,
    masking_strategy="type_specific",
    enable_nlp=True,
    generate_json=True,
    generate_pdf=True
):
    """
    Process a document from extraction to security reports.

    Returns a structured pipeline result.
    """

    result = {
        "system": "SENTINEL AI",
        "status": "failed",
        "document_name": None,
        "extraction": None,
        "analysis": None,
        "reports": {},
        "error": None
    }

    try:
        # STEP 1: Validate input path
        if not isinstance(file_path, (str, Path)):
            raise TypeError("File path must be a string or Path.")

        if not str(file_path).strip():
            raise ValueError("Document path cannot be empty.")

        document_path = Path(file_path).expanduser()

        result["document_name"] = document_path.name

        # STEP 2: Extract document text
        extraction = read_document(document_path)

        if extraction.get("status") != "success":
            raise ValueError(
                extraction.get(
                    "error",
                    "Document extraction failed."
                )
            )

        extracted_text = extraction.get("text")

        if not isinstance(extracted_text, str):
            raise ValueError("Extracted document text is invalid.")

        if not extracted_text.strip():
            raise ValueError("Document contains no readable text.")

        result["extraction"] = {
            "status": "success",
            "metadata": extraction.get("metadata", {}),
            "statistics": extraction.get("statistics", {})
        }

        # STEP 3: Run complete AI analysis
        analysis = analyze_text(
            extracted_text,
            masking_strategy=masking_strategy,
            enable_nlp=enable_nlp
        )

        if analysis.get("status") != "Analysis Completed":
            raise ValueError("AI document analysis failed.")

        result["analysis"] = {
            "status": analysis["status"],
            "document": analysis["document"],
            "detection": {
                "total_findings": analysis["detection"][
                    "total_findings"
                ]
            },
            "risk_assessment": analysis["risk_assessment"],
            "duplicate_analysis": analysis["duplicate_analysis"],
            "masking": {
                "total_masked": analysis["masking"]["total_masked"],
                "strategy": analysis["masking"]["strategy"]
            }
        }

        # STEP 4: Generate JSON report
        if generate_json:

            json_report = create_security_report(
                extracted_text,
                document_name=document_path.name,
                masking_strategy=masking_strategy
            )

            json_path = save_security_report(json_report)

            result["reports"]["json"] = str(json_path)

        # STEP 5: Generate PDF report
        if generate_pdf:

            pdf_report = generate_pdf_report(
                extracted_text,
                document_name=document_path.name,
                masking_strategy=masking_strategy
            )

            result["reports"]["pdf"] = pdf_report["report_path"]

        # STEP 6: Complete
        result["status"] = "success"

        logger.info(
            "Document pipeline completed: %s",
            document_path.name
        )

        return result

    except Exception as error:

        logger.error(
            "Document pipeline failed: %s",
            type(error).__name__
        )

        result["error"] = str(error)

        return result


def print_pipeline_report(result):
    """Print a privacy-conscious pipeline summary."""

    print("\n" + "=" * 55)
    print("       SENTINEL AI - AUTOMATIC DOCUMENT PIPELINE")
    print("=" * 55)

    print("Status:", result["status"])
    print("Document:", result["document_name"])

    if result["status"] != "success":
        print("Error:", result["error"])
        return

    extraction = result["extraction"]
    analysis = result["analysis"]

    print("\nDOCUMENT EXTRACTION")
    print("Status:", extraction["status"])
    print("Statistics:", extraction["statistics"])

    print("\nAI SECURITY ANALYSIS")
    print(
        "Total Findings:",
        analysis["detection"]["total_findings"]
    )

    advanced = analysis["risk_assessment"]["advanced"]

    print("Risk Score:", advanced["risk_score"])
    print("Risk Level:", advanced["risk_level"])

    print("\nMASKING")
    print("Total Masked:", analysis["masking"]["total_masked"])
    print("Strategy:", analysis["masking"]["strategy"])

    print("\nGENERATED REPORTS")

    for report_type, report_path in result["reports"].items():
        print(f"{report_type.upper()}: {report_path}")

    print("\n" + "=" * 55)
    print("       PIPELINE COMPLETED SUCCESSFULLY")
    print("=" * 55)


def main():

    print("\n==============================================")
    print("       SENTINEL AI DOCUMENT PIPELINE")
    print("==============================================")

    file_path = input(
        "\nEnter PDF / DOCX / TXT document path: "
    ).strip().strip('"')

    result = process_document(
        file_path,
        masking_strategy="type_specific",
        enable_nlp=True,
        generate_json=True,
        generate_pdf=True
    )

    print_pipeline_report(result)


if __name__ == "__main__":
    main()
