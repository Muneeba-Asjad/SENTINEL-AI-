
"""
SENTINEL AI - Batch Analytics Engine

Generates privacy-safe analytics from batch document results.
"""

from datetime import datetime, timezone
import math


RISK_LEVELS = ("Critical", "High", "Medium", "Low")


def safe_number(value):
    """Convert valid finite numeric values into a safe score."""

    if isinstance(value, bool):
        return 0

    if not isinstance(value, (int, float)):
        return 0

    if not math.isfinite(value):
        return 0

    return float(max(0, min(100, value)))


def normalize_level(level, risk_score=0):
    """Normalize a risk level or determine it from its score."""

    if isinstance(level, str):
        normalized = level.strip().title()

        if normalized in RISK_LEVELS:
            return normalized

    score = safe_number(risk_score)

    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"

    return "Low"


def build_batch_analytics(batch_result):
    """Build privacy-safe statistics from batch results."""

    if not isinstance(batch_result, dict):
        raise TypeError("Batch result must be a dictionary.")

    if batch_result.get("status") != "completed":
        raise ValueError("Batch processing is not completed.")

    results = batch_result.get("results")

    if not isinstance(results, list):
        raise ValueError("Batch result must contain a results list.")

    total_documents = len(results)
    successful_documents = 0
    failed_documents = 0
    total_findings = 0
    total_risk = 0.0

    risk_distribution = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    highest_risk_document = None

    for document in results:

        if not isinstance(document, dict):
            failed_documents += 1
            continue

        if document.get("status") != "completed":
            failed_documents += 1
            continue

        successful_documents += 1

        risk_score = safe_number(
            document.get("risk_score", 0)
        )

        risk_level = normalize_level(
            document.get("risk_level"),
            risk_score
        )

        total_risk += risk_score
        risk_distribution[risk_level] += 1

        analysis = document.get("analysis", {})

        if not isinstance(analysis, dict):
            analysis = {}

        findings = analysis.get("findings", [])

        if isinstance(findings, list):
            total_findings += sum(
                1 for finding in findings
                if isinstance(finding, dict)
            )

        if (
            highest_risk_document is None
            or risk_score > highest_risk_document["risk_score"]
        ):
            highest_risk_document = {
                "document_name": str(
                    document.get("file_name", "Unknown")
                )[:120],
                "risk_score": risk_score,
                "risk_level": risk_level
            }

    average_risk = (
        round(total_risk / successful_documents, 2)
        if successful_documents > 0
        else 0
    )

    return {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "overview": {
            "total_documents": total_documents,
            "successful_documents": successful_documents,
            "failed_documents": failed_documents,
            "total_findings": total_findings,
            "average_risk_score": average_risk
        },

        "risk_distribution": risk_distribution,

        "highest_risk_document": highest_risk_document,

        "privacy_safe": True,

        "disclaimer": (
            "Analytics are based on document processing results "
            "and configured risk assessment rules."
        )
    }


def print_batch_analytics(result):
    """Print batch analytics in readable format."""

    if not isinstance(result, dict):
        raise TypeError("Analytics result must be a dictionary.")

    overview = result.get("overview", {})

    print("\nSENTINEL AI - BATCH ANALYTICS")
    print("=" * 45)

    print("\nDOCUMENT OVERVIEW")
    print("-" * 45)

    for key, value in overview.items():
        print(f"{key.replace('_', ' ').title()}: {value}")

    print("\nRISK DISTRIBUTION")
    print("-" * 45)

    for level, count in result.get(
        "risk_distribution", {}
    ).items():
        print(f"{level}: {count}")

    print("\nHIGHEST RISK DOCUMENT")
    print("-" * 45)

    highest = result.get("highest_risk_document")

    if highest:
        print("Document:", highest["document_name"])
        print("Risk Score:", highest["risk_score"])
        print("Risk Level:", highest["risk_level"])
    else:
        print("No successful documents available.")

    print("\nPrivacy Safe:", result.get("privacy_safe", False))
    print(result.get("disclaimer", ""))
    print("=" * 45)
