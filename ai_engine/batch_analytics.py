
"""
SENTINEL AI - Batch Analytics Engine

Generates dashboard-ready analytics from batch processing results.
Does not expose sensitive document values.
"""

from collections import Counter
from datetime import datetime, timezone


RISK_LEVELS = ("Critical", "High", "Medium", "Low")


def safe_number(value, default=0):
    """Accept only finite numeric values."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default

    if value != value or value in (float("inf"), float("-inf")):
        return default

    return float(value)


def normalize_level(level, score):
    """Normalize risk level and use score as a fallback."""
    if isinstance(level, str):
        normalized = level.strip().title()
        if normalized in RISK_LEVELS:
            return normalized

    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def build_batch_analytics(batch_result):
    """Build privacy-safe analytics for dashboard consumption."""

    if not isinstance(batch_result, dict):
        raise TypeError("Batch result must be a dictionary.")

    if batch_result.get("status") != "completed":
        raise ValueError("Batch processing is not completed.")

    documents = batch_result.get("results", [])

    if not isinstance(documents, list):
        raise TypeError("Batch results must be a list.")

    successful = []
    failed = []
    distribution = Counter()
    total_findings = 0
    total_risk = 0.0
    highest_risk = None
    document_summaries = []

    for item in documents:
        if not isinstance(item, dict):
            continue

        status = item.get("status", "unknown")

        if status != "completed":
            failed.append(item)
            document_summaries.append({
                "document_name": str(item.get("file_name", "Unknown")),
                "status": "failed",
                "risk_score": 0,
                "risk_level": "Unknown",
                "finding_count": 0
            })
            continue

        score = safe_number(item.get("risk_score", 0))
        score = max(0.0, min(100.0, score))
        level = normalize_level(item.get("risk_level"), score)

        analysis = item.get("analysis", {})
        if not isinstance(analysis, dict):
            analysis = {}

        findings = analysis.get("findings", [])
        if not isinstance(findings, list):
            findings = []

        finding_count = len(findings)

        successful.append(item)
        distribution[level] += 1
        total_findings += finding_count
        total_risk += score

        summary = {
            "document_name": str(item.get("file_name", "Unknown")),
            "status": "completed",
            "risk_score": round(score, 2),
            "risk_level": level,
            "finding_count": finding_count
        }

        document_summaries.append(summary)

        if highest_risk is None or score > highest_risk["risk_score"]:
            highest_risk = summary

    total_documents = len(successful) + len(failed)

    average_risk = (
        round(total_risk / len(successful), 2)
        if successful else 0
    )

    return {
        "status": "success",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overview": {
            "total_documents": total_documents,
            "successful_documents": len(successful),
            "failed_documents": len(failed),
            "total_findings": total_findings,
            "average_risk_score": average_risk
        },
        "risk_distribution": {
            level: distribution.get(level, 0)
            for level in RISK_LEVELS
        },
        "highest_risk_document": highest_risk,
        "documents": document_summaries,
        "privacy_safe": True
    }


def print_batch_analytics(analytics):
    """Print a readable analytics summary."""

    if not isinstance(analytics, dict):
        raise TypeError("Analytics must be a dictionary.")

    overview = analytics["overview"]

    print("\nSENTINEL AI - BATCH ANALYTICS")
    print("=" * 45)
    print(f"Total Documents: {overview['total_documents']}")
    print(f"Successful: {overview['successful_documents']}")
    print(f"Failed: {overview['failed_documents']}")
    print(f"Total Findings: {overview['total_findings']}")
    print(f"Average Risk: {overview['average_risk_score']}/100")

    print("\nRISK DISTRIBUTION")
    print("-" * 30)

    for level, count in analytics["risk_distribution"].items():
        print(f"{level}: {count}")

    highest = analytics.get("highest_risk_document")

    if highest:
        print("\nHIGHEST RISK DOCUMENT")
        print("-" * 30)
        print(f"Name: {highest['document_name']}")
        print(f"Score: {highest['risk_score']}")
        print(f"Level: {highest['risk_level']}")


if __name__ == "__main__":
    sample = {
        "status": "completed",
        "results": [
            {
                "file_name": "employee.txt",
                "status": "completed",
                "risk_score": 95,
                "risk_level": "Critical",
                "analysis": {
                    "findings": [
                        {"type": "CNIC"},
                        {"type": "Password"}
                    ]
                }
            },
            {
                "file_name": "public.txt",
                "status": "completed",
                "risk_score": 20,
                "risk_level": "Low",
                "analysis": {"findings": []}
            },
            {
                "file_name": "failed.pdf",
                "status": "failed"
            }
        ]
    }

    result = build_batch_analytics(sample)
    print_batch_analytics(result)
