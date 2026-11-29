
import re

# Sensitive information categories
SENSITIVE_PATTERNS = {
    "CNIC": {
        "category": "Personal Identifiable Information",
        "pattern": r"\b\d{5}-\d{7}-\d\b"
    },
    "Email": {
        "category": "Contact Information",
        "pattern": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    },
    "Phone Number": {
        "category": "Contact Information",
        "pattern": r"\b(?:\+92|0)?3\d{2}[- ]?\d{7}\b"
    },
    "Credit Card": {
        "category": "Financial Information",
        "pattern": r"\b(?:\d[ -]*?){13,19}\b"
    },
    "Password": {
        "category": "Credentials and Secrets",
        "pattern": r"(?i)\b(password|passwd|pwd)\s*[:=]\s*\S+"
    },
    "API Key": {
        "category": "Credentials and Secrets",
        "pattern": r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*\S+"
    },
    "Date of Birth": {
        "category": "Personal Identifiable Information",
        "pattern": r"\b\d{2}[/-]\d{2}[/-]\d{4}\b"
    }
}


def classify_text(text):
    """
    Detect sensitive information and classify it into categories.
    """

    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    findings = []

    for label, details in SENSITIVE_PATTERNS.items():
        matches = re.finditer(details["pattern"], text)

        for match in matches:
            findings.append({
                "type": label,
                "category": details["category"],
                "value": match.group(),
                "start": match.start(),
                "end": match.end()
            })

    return findings


if __name__ == "__main__":
    sample_text = """
    Name: Ali
    CNIC: 35202-1234567-1
    Email: ali@example.com
    Phone: 03001234567
    Password: Ali@123
    """

    results = classify_text(sample_text)

    for item in results:
        print(item)

# Risk levels for sensitive information
RISK_LEVELS = {
    "CNIC": 90,
    "Credit Card": 95,
    "Password": 100,
    "API Key": 100,
    "Email": 45,
    "Phone Number": 50,
    "Date of Birth": 70
}


def calculate_risk(findings):
    """
    Calculate risk score and level for detected sensitive information.
    """

    risk_results = []

    for finding in findings:
        score = RISK_LEVELS.get(finding["type"], 30)

        if score >= 80:
            level = "High"
        elif score >= 50:
            level = "Medium"
        else:
            level = "Low"

        result = finding.copy()
        result["risk_score"] = score
        result["risk_level"] = level

        risk_results.append(result)

    return risk_results

def calculate_document_risk(risk_results):
    """
    Calculate the overall risk score of a document.
    """

    if not risk_results:
        return {
            "overall_score": 0,
            "risk_level": "Safe",
            "total_findings": 0,
            "reasons": ["No sensitive information detected."]
        }

    scores = [item["risk_score"] for item in risk_results]

    # Average risk score of all findings
    average_score = round(sum(scores) / len(scores))

    # Assign overall risk level
    if average_score >= 80:
        level = "High"
    elif average_score >= 50:
        level = "Medium"
    else:
        level = "Low"

    # Explain why the document received this score
    reasons = []

    categories = set(item["category"] for item in risk_results)

    for category in categories:
        reasons.append(f"Sensitive information found: {category}")

    high_risk_items = [
        item["type"] for item in risk_results
        if item["risk_level"] == "High"
    ]

    if high_risk_items:
        reasons.append(
            "High-risk data detected: " + ", ".join(high_risk_items)
        )

    return {
        "overall_score": average_score,
        "risk_level": level,
        "total_findings": len(risk_results),
        "reasons": reasons
    }

def get_category_summary(findings):
    """
    Count sensitive findings in each category.
    """

    summary = {}

    for finding in findings:
        category = finding["category"]

        if category not in summary:
            summary[category] = {
                "count": 0,
                "items": []
            }

        summary[category]["count"] += 1

        if finding["type"] not in summary[category]["items"]:
            summary[category]["items"].append(finding["type"])

    return summary
