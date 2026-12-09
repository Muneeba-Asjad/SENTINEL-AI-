
"""
SENTINEL AI - Detection Confidence Analyzer

Analyzes confidence scores returned by the existing classifier.
Does not expose detected sensitive values.
"""

from ai_engine.classifier import classify_text


def normalize_confidence(value):
    """Convert confidence into a percentage between 0 and 100."""
    if isinstance(value, bool):
        return None

    try:
        score = float(value)
    except (TypeError, ValueError):
        return None

    if score != score or score in (float("inf"), float("-inf")):
        return None

    # Support both 0-1 and 0-100 confidence formats.
    if 0 <= score <= 1:
        score *= 100

    if not 0 <= score <= 100:
        return None

    return round(score, 2)


def get_confidence_level(score):
    """Assign a confidence level."""
    if score is None:
        return "Unknown"

    if score >= 80:
        return "High"

    if score >= 50:
        return "Medium"

    return "Low"


def analyze_detection_confidence(text):
    """
    Run the real classifier and analyze confidence values.

    Sensitive values and original document text are not returned.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Input text must be a non-empty string.")

    findings = classify_text(text)

    if not isinstance(findings, list):
        raise ValueError("Classifier returned an invalid result.")

    results = []
    level_counts = {
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Unknown": 0,
    }

    total_score = 0
    scored_count = 0

    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise ValueError(
                f"Invalid classifier finding at index {index}."
            )

        score = normalize_confidence(finding.get("confidence"))
        level = get_confidence_level(score)

        level_counts[level] += 1

        if score is not None:
            total_score += score
            scored_count += 1

        # Do not include raw detected values in the report.
        results.append({
            "finding_index": index,
            "entity_type": str(
                finding.get("type", finding.get("category", "Unknown"))
            ),
            "confidence": score,
            "confidence_level": level,
        })

    average_confidence = (
        round(total_score / scored_count, 2)
        if scored_count
        else None
    )

    return {
        "total_findings": len(results),
        "average_confidence": average_confidence,
        "scored_findings": scored_count,
        "unscored_findings": level_counts["Unknown"],
        "confidence_distribution": level_counts,
        "findings": results,
        "privacy_safe": True,
        "disclaimer": (
            "Confidence scores represent the classifier's estimates. "
            "They are not a guarantee that a detection is correct."
        ),
    }


def print_confidence_report(report):
    """Print a privacy-safe confidence report."""
    if not isinstance(report, dict):
        raise ValueError("Report must be a dictionary.")

    print("\nSENTINEL AI - DETECTION CONFIDENCE REPORT")
    print("=" * 55)

    print(f"Total Findings: {report.get('total_findings', 0)}")
    print(f"Scored Findings: {report.get('scored_findings', 0)}")
    print(f"Unscored Findings: {report.get('unscored_findings', 0)}")

    average = report.get("average_confidence")
    print(
        "Average Confidence: "
        + (f"{average}%" if average is not None else "Not available")
    )

    print("\nCONFIDENCE DISTRIBUTION")
    print("-" * 55)

    distribution = report.get("confidence_distribution", {})

    for level in ("High", "Medium", "Low", "Unknown"):
        print(f"{level}: {distribution.get(level, 0)}")

    print("\nINDIVIDUAL FINDINGS")
    print("-" * 55)

    for finding in report.get("findings", []):
        score = finding.get("confidence")
        score_text = f"{score}%" if score is not None else "N/A"

        print(
            f"{finding.get('entity_type', 'Unknown')} | "
            f"Confidence: {score_text} | "
            f"Level: {finding.get('confidence_level', 'Unknown')}"
        )

    print(f"\nPrivacy Safe: {report.get('privacy_safe', False)}")
    print(report.get("disclaimer", ""))
    print("=" * 55)


if __name__ == "__main__":
    sample_text = (
        "My CNIC is 35202-1234567-1 "
        "and email is test.user@gmail.com"
    )

    result = analyze_detection_confidence(sample_text)
    print_confidence_report(result)
