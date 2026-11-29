
import re
from datetime import datetime

# Classifier configuration
CLASSIFIER_CONFIG = {
    "min_risk_score": 0,
    "max_risk_score": 100,
    "enable_position_tracking": True,
    "enable_confidence_scores": True,
    "remove_duplicate_findings": True,
    "supported_language": "en"
}

# Sensitive information categories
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

# Sensitive information detection patterns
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

    "Date of Birth": {
        "category": "Personal Identifiable Information",
        "pattern": r"(?<!\d)(?:\d{1,2}[-/]\d{1,2}[-/]\d{4}|\d{4}-\d{2}-\d{2})(?!\d)"
    }
}

# Risk scores for sensitive information
RISK_LEVELS = {
    "CNIC": 90,
    "Credit Card": 95,
    "Password": 100,
    "API Key": 100,
    "Email": 45,
    "Phone Number": 50,
    "Date of Birth": 70
}


# Validate credit card using Luhn Algorithm
def is_valid_credit_card(number):

    # Reject CNIC format
    if re.fullmatch(r"\d{5}-\d{7}-\d", number):
        return False

    # Remove spaces and hyphens
    digits = re.sub(r"\D", "", number)

    # Card numbers must contain 13 to 19 digits
    if not 13 <= len(digits) <= 19:
        return False

    # Apply Luhn Algorithm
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


# Validate date formats
def is_valid_date(date_string):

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


# Convert risk score into severity level
def get_risk_level(score):

    if score >= 80:
        return "Critical"

    elif score >= 60:
        return "High"

    elif score >= 40:
        return "Medium"

    elif score > 0:
        return "Low"

    return "None"


# Detect sensitive information in text
def classify_text(text):

    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    findings = []

    for label, details in SENSITIVE_PATTERNS.items():

        pattern = details["pattern"]

        for match in re.finditer(pattern, text):

            value = match.group()

            # Validate credit card candidates
            if label == "Credit Card":

                if not is_valid_credit_card(value):
                    continue

            # Validate date candidates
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

    # Remove duplicate findings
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

    # Sort findings by their text position
    findings.sort(key=lambda item: item["start"])

    return findings


# Calculate risk for each finding
def calculate_risk(findings):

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


# Calculate overall document risk
def calculate_document_risk(risk_results):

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


# Generate category statistics
def get_category_summary(findings):

    summary = {}

    for finding in findings:

        category = finding["category"]

        summary[category] = summary.get(category, 0) + 1

    return summary


# Generate complete classification summary
def get_classification_summary(text):

    findings = classify_text(text)

    risk_results = calculate_risk(findings)

    document_risk = calculate_document_risk(risk_results)

    return {
        "findings": risk_results,
        "category_summary": get_category_summary(findings),
        "document_risk": document_risk
    }


# Run classifier tests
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

    Test Card: 4111 1111 1111 1111

    Invalid Card: 4111 1111 1111 1112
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
