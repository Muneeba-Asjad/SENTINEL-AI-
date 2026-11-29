
import re
from datetime import datetime


# ==========================================
# 1. CLASSIFIER CONFIGURATION
# ==========================================

CLASSIFIER_CONFIG = {
    "min_risk_score": 0,
    "max_risk_score": 100,
    "enable_position_tracking": True,
    "enable_confidence_scores": True,
    "remove_duplicate_findings": True,
    "supported_language": "en"
}


# ==========================================
# 2. SENSITIVE INFORMATION CATEGORIES
# ==========================================

SENSITIVE_CATEGORIES = {
    "Personal Identifiable Information": [
        "CNIC",
        "Date of Birth",
        "IP Address"
    ],
    "Contact Information": [
        "Email",
        "Phone Number",
        "Address"
    ],
    "Financial Information": [
        "Credit Card",
        "Bank Account"
    ],
    "Credentials and Secrets": [
        "Password",
        "API Key"
    ],
    "Confidential Information": [
        "Confidential Data"
    ]
}


# ==========================================
# 3. SENSITIVE INFORMATION PATTERNS
# ==========================================

SENSITIVE_PATTERNS = {
    "CNIC": {
        "category": "Personal Identifiable Information",
        "pattern": r"(?<!\d)\d{5}-\d{7}-\d(?!\d)"
    },

    "Email": {
        "category": "Contact Information",
        "pattern": r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9._%+-])"
    },

    "Phone Number": {
        "category": "Contact Information",
        "pattern": r"(?<!\d)(?:(?:\+92|0092|0)[\s-]?)?3\d{2}[\s-]?\d{7}(?!\d)"
    },

    "Credit Card": {
        "category": "Financial Information",
        "pattern": r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"
    },

    "Password": {
        "category": "Credentials and Secrets",
        "pattern": r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*[^\s,;]+"
    },

    "API Key": {
        "category": "Credentials and Secrets",
        "pattern": r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*[^\s,;]+"
    },

    # Date detection supports multiple formats
    "Date of Birth": {
        "category": "Personal Identifiable Information",
        "pattern": r"(?<!\d)(?:\d{1,2}[-/]\d{1,2}[-/]\d{4}|\d{4}-\d{2}-\d{2})(?!\d)"
    }
}


# ==========================================
# 4. RISK SCORES
# ==========================================

RISK_LEVELS = {
    "CNIC": 90,
    "Credit Card": 95,
    "Password": 100,
    "API Key": 100,
    "Email": 45,
    "Phone Number": 50,
    "Date of Birth": 70
}


# ==========================================
# 5. CREDIT CARD VALIDATION
# ==========================================

def is_valid_credit_card(number):
    """Validate a card number using the Luhn algorithm."""

    digits = re.sub(r"\D", "", number)

    if not 13 <= len(digits) <= 19:
        return False

    total = 0
    reverse_digits = digits[::-1]

    for index, digit in enumerate(reverse_digits):
        value = int(digit)

        if index % 2 == 1:
            value *= 2

            if value > 9:
                value -= 9

        total += value

    return total % 10 == 0


# ==========================================
# 6. DATE OF BIRTH VALIDATION
# ==========================================

def is_valid_date(date_string):
    """Validate date formats and reject impossible dates."""

    formats = [
        "%d/%m/%Y",
        "%d-%m-%Y",
        "%m/%d/%Y",
        "%m-%d-%Y",
        "%Y-%m-%d"
    ]

    for date_format in formats:
        try:
            datetime.strptime(date_string, date_format)
            return True
        except ValueError:
            continue

    return False


# ==========================================
# 7. RISK SEVERITY LEVEL
# ==========================================

def get_risk_level(score):
    """Convert numeric risk score into severity level."""

    if score >= 80:
        return "Critical"
    elif score >= 60:
        return "High"
    elif score >= 40:
        return "Medium"
    elif score > 0:
        return "Low"

    return "None"


# ==========================================
# 8. SENSITIVE DATA CLASSIFICATION
# ==========================================

def classify_text(text):
    """Find sensitive information in supplied text."""

    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    findings = []

    for label, details in SENSITIVE_PATTERNS.items():

        pattern = details["pattern"]

        for match in re.finditer(pattern, text):

            value = match.group()

            # Credit card validation
            if label == "Credit Card":
                if not is_valid_credit_card(value):
                    continue

            # Date of birth validation
            if label == "Date of Birth":
                if not is_valid_date(value):
                    continue

            finding = {
                "type": label,
                "category": details["category"],
                "value": value,
                "start": match.start(),
                "end": match.end()
            }

            if CLASSIFIER_CONFIG["enable_confidence_scores"]:
                finding["confidence"] = 0.95

            findings.append(finding)

    # Duplicate removal
    if CLASSIFIER_CONFIG["remove_duplicate_findings"]:

        unique_findings = []
        seen = set()

        for finding in findings:

            key = (
                finding["type"],
                finding["start"],
                finding["end"]
            )

            if key not in seen:
                seen.add(key)
                unique_findings.append(finding)

        findings = unique_findings

    findings.sort(key=lambda item: item["start"])

    return findings


# ==========================================
# 9. INDIVIDUAL RISK CALCULATION
# ==========================================

def calculate_risk(findings):
    """Calculate risk score for each sensitive finding."""

    if not isinstance(findings, list):
        raise TypeError("Findings must be provided as a list.")

    risk_results = []

    for finding in findings:

        result = finding.copy()

        score = RISK_LEVELS.get(result["type"], 30)

        result["risk_score"] = score
        result["risk_level"] = get_risk_level(score)

        risk_results.append(result)

    return risk_results


# ==========================================
# 10. DOCUMENT RISK CALCULATION
# ==========================================

def calculate_document_risk(risk_results):
    """Calculate overall document risk."""

    if not risk_results:
        return {
            "risk_score": 0,
            "risk_level": "None",
            "total_findings": 0
        }

    scores = [
        item.get("risk_score", 0)
        for item in risk_results
    ]

    average_score = round(sum(scores) / len(scores))

    return {
        "risk_score": average_score,
        "risk_level": get_risk_level(average_score),
        "total_findings": len(risk_results)
    }


# ==========================================
# 11. CATEGORY SUMMARY
# ==========================================

def get_category_summary(findings):
    """Count sensitive findings by category."""

    summary = {}

    for finding in findings:
        category = finding["category"]
        summary[category] = summary.get(category, 0) + 1

    return summary


# ==========================================
# 12. COMPLETE CLASSIFICATION SUMMARY
# ==========================================

def get_classification_summary(text):
    """Generate complete classification and risk summary."""

    findings = classify_text(text)

    risk_results = calculate_risk(findings)

    document_risk = calculate_document_risk(risk_results)

    return {
        "findings": risk_results,
        "category_summary": get_category_summary(findings),
        "document_risk": document_risk
    }


# ==========================================
# 13. MAIN TEST
# ==========================================

if __name__ == "__main__":

    sample_text = """
    Name: Ali
    CNIC: 35202-1234567-1
    Email: test.user123@gmail.com
    Phone: 03001234567
    International Phone: +923001234567
    Password: MySecret123

    DOB: 15/08/2004
    Birth Date: 15-08-2004
    ISO Date: 2004-08-15
    Invalid Date: 35/15/2004
    """

    results = get_classification_summary(sample_text)

    print("\nSENTINEL AI - CLASSIFIER TEST")
    print("=" * 45)

    print("\nDetected Sensitive Information:")

    for finding in results["findings"]:
        print(finding)

    print("\nDocument Risk:")
    print(results["document_risk"])

    print("\nCategory Summary:")
    print(results["category_summary"])
