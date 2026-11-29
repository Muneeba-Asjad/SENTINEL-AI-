
"""
SENTINEL AI - Sensitive Data Context Analyzer

Analyzes surrounding text to understand the context
of detected sensitive information.

This is a rule-based context analyzer, not a trained ML model.
"""

import re
from collections import Counter


CONTEXT_RULES = {
    "Credential Context": {
        "keywords": [
            "password", "passwd", "pwd", "secret",
            "api key", "api_key", "token",
            "access key", "private key", "credential",
            "login", "authentication"
        ],
        "priority": "Critical"
    },

    "Financial Context": {
        "keywords": [
            "bank", "account", "iban", "payment",
            "transaction", "credit card", "debit card",
            "billing", "salary", "invoice", "finance"
        ],
        "priority": "High"
    },

    "Identity Context": {
        "keywords": [
            "cnic", "national id", "identity",
            "passport", "date of birth", "dob",
            "employee id", "customer id", "personal information"
        ],
        "priority": "High"
    },

    "Contact Context": {
        "keywords": [
            "email", "phone", "mobile",
            "contact", "telephone", "address"
        ],
        "priority": "Medium"
    },

    "Healthcare Context": {
        "keywords": [
            "patient", "medical", "hospital",
            "diagnosis", "prescription", "health",
            "doctor", "clinical", "medical record"
        ],
        "priority": "High"
    },

    "Testing Context": {
        "keywords": [
            "dummy", "sample", "example",
            "test data", "placeholder", "mock",
            "testing", "demo"
        ],
        "priority": "Low"
    }
}


def get_context_window(text, start, end, window=100):
    """Get nearby text without returning the sensitive value itself."""

    left = max(0, start - window)
    right = min(len(text), end + window)

    return text[left:right]


def normalize_text(value):
    """Normalize text for keyword matching."""

    return re.sub(
        r"[^a-z0-9_\s]",
        " ",
        str(value).lower()
    )


def analyze_context_window(context):
    """Identify context categories from surrounding text."""

    normalized = normalize_text(context)

    matches = []

    for category, config in CONTEXT_RULES.items():

        matched_keywords = []

        for keyword in config["keywords"]:

            pattern = (
                r"(?<![a-z0-9_])"
                + re.escape(keyword.lower())
                + r"(?![a-z0-9_])"
            )

            if re.search(pattern, normalized):
                matched_keywords.append(keyword)

        if matched_keywords:

            matches.append({
                "category": category,
                "priority": config["priority"],
                "matched_keywords": matched_keywords,
                "match_count": len(matched_keywords)
            })

    return matches


def get_context_severity(matches):
    """Determine severity from context categories."""

    if not matches:
        return "Unknown"

    priority_order = {
        "Critical": 4,
        "High": 3,
        "Medium": 2,
        "Low": 1
    }

    return max(
        matches,
        key=lambda item: priority_order.get(
            item["priority"], 0
        )
    )["priority"]


def analyze_finding_context(text, finding, window=100):
    """Analyze the context surrounding one finding."""

    if not isinstance(finding, dict):
        return None

    start = finding.get("start")
    end = finding.get("end")

    if not isinstance(start, int) or not isinstance(end, int):
        return None

    if start < 0 or end <= start or end > len(text):
        return None

    context = get_context_window(
        text,
        start,
        end,
        window
    )

    matches = analyze_context_window(context)

    return {
        "finding_type": str(
            finding.get("type", "Unknown")
        ),
        "start": start,
        "end": end,
        "context_categories": [
            item["category"] for item in matches
        ],
        "context_priority": get_context_severity(matches),
        "matched_keywords": sorted({
            keyword
            for item in matches
            for keyword in item["matched_keywords"]
        }),
        "context_detected": bool(matches)
    }


def analyze_document_context(text, findings, window=100):
    """
    Analyze context for all findings.

    Original sensitive values and raw context are never returned.
    """

    if not isinstance(text, str):
        raise TypeError("Text must be a string.")

    if not isinstance(findings, list):
        raise TypeError("Findings must be a list.")

    if not isinstance(window, int) or window < 0:
        raise ValueError("Window must be a non-negative integer.")

    results = []

    for finding in findings:

        result = analyze_finding_context(
            text,
            finding,
            window
        )

        if result:
            results.append(result)

    category_counts = Counter(
        category
        for result in results
        for category in result["context_categories"]
    )

    detected_count = sum(
        1 for result in results
        if result["context_detected"]
    )

    return {
        "status": "success",
        "total_findings_analyzed": len(results),
        "findings_with_context": detected_count,
        "findings_without_context": len(results) - detected_count,
        "context_category_summary": dict(category_counts),
        "results": results
    }


def print_context_report(report):
    """Display context analysis report."""

    print("\nSENTINEL AI - CONTEXT ANALYSIS")
    print("=" * 55)

    print(
        "Findings Analyzed:",
        report["total_findings_analyzed"]
    )

    print(
        "Findings With Context:",
        report["findings_with_context"]
    )

    print("\nCONTEXT CATEGORIES")

    for category, count in report[
        "context_category_summary"
    ].items():

        print(f"{category}: {count}")

    print("\nFINDING ANALYSIS")

    for index, result in enumerate(
        report["results"],
        start=1
    ):

        print(f"\nFinding #{index}")
        print("Type:", result["finding_type"])
        print("Categories:", result["context_categories"])
        print("Priority:", result["context_priority"])
        print("Keywords:", result["matched_keywords"])


if __name__ == "__main__":

    from ai_engine.classifier import classify_text

    sample_text = """
    Employee Record:
    Customer CNIC: 35202-1234567-1
    Account Password: MySecret123
    Bank Account: 1234567890
    Test Email: test@example.com
    """

    findings = classify_text(sample_text)

    report = analyze_document_context(
        sample_text,
        findings
    )

    print_context_report(report)
