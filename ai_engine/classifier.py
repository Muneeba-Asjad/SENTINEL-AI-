
import re
import ipaddress
from datetime import datetime


# ============================================================
# 1. CLASSIFIER CONFIGURATION
# ============================================================

CLASSIFIER_CONFIG = {
    "min_risk_score": 0,
    "max_risk_score": 100,
    "enable_position_tracking": True,
    "enable_confidence_scores": True,
    "remove_duplicate_findings": True,
    "supported_language": "en"
}


# ============================================================
# 2. SENSITIVE DATA CATEGORIES
# ============================================================

SENSITIVE_CATEGORIES = {
    "Personal Identifiable Information": [
        "CNIC",
        "Date of Birth",
        "IPv4 Address"
    ],
    "Contact Information": [
        "Email",
        "Phone Number"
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


# ============================================================
# 3. DETECTION PATTERNS
# ============================================================

SENSITIVE_PATTERNS = {
    "CNIC": {
        "category": "Personal Identifiable Information",
        "pattern": r"(?<!\d)\d{5}-\d{7}-\d(?!\d)"
    },

    "Email": {
        "category": "Contact Information",
        "pattern": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    },

    "Phone Number": {
        "category": "Contact Information",
        "pattern": r"(?<!\d)(?:(?:\+92|0092|0)[\s-]?)?3\d{2}[\s-]?\d{7}(?!\d)"
    },

    "Credit Card": {
        "category": "Financial Information",
        "pattern": r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"
    },

    "Bank Account": {
        "category": "Financial Information",
        "pattern": r"\bPK\d{2}[A-Z]{4}\d{16}\b|(?i)(?:account number|bank account)\s*[:= -]?\s*\d{8,20}"
    },

    "Password": {
        "category": "Credentials and Secrets",
        "pattern": r"(?i)(?:password|passwd|pwd)\s*[:=]\s*[\"']?([^\s\"']{4,})"
    },

    "API Key": {
        "category": "Credentials and Secrets",
        "pattern": r"(?i)(?:api[_ -]?key|access[_ -]?token|secret[_ -]?key|token)\s*[:=]\s*[\"']?([A-Za-z0-9_\-./+=]{8,})|(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])"
    },

    "IPv4 Address": {
        "category": "Personal Identifiable Information",
        "pattern": r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"
    },

    "Date of Birth": {
        "category": "Personal Identifiable Information",
        "pattern": r"(?<!\d)(?:\d{1,2}[/-]\d{1,2}[/-]\d{4}|\d{4}[/-]\d{1,2}[/-]\d{1,2})(?!\d)"
    },

    "Confidential Data": {
        "category": "Confidential Information",
        "pattern": r"(?i)\b(?:CONFIDENTIAL|INTERNAL USE ONLY|STRICTLY CONFIDENTIAL|TOP SECRET|PRIVATE INFORMATION)\b"
    }
}


# ============================================================
# 4. RISK SCORES
# ============================================================

RISK_LEVELS = {
    "CNIC": 90,
    "Credit Card": 95,
    "Bank Account": 90,
    "Password": 100,
    "API Key": 100,
    "Email": 45,
    "Phone Number": 50,
    "IPv4 Address": 60,
    "Date of Birth": 70,
    "Confidential Data": 85
}


# ============================================================
# 5. CONFIGURATION VALIDATION
# ============================================================

def validate_classifier_configuration():

    if not isinstance(CLASSIFIER_CONFIG["min_risk_score"], int):
        raise ValueError("Minimum risk score must be an integer.")

    if not isinstance(CLASSIFIER_CONFIG["max_risk_score"], int):
        raise ValueError("Maximum risk score must be an integer.")

    if CLASSIFIER_CONFIG["min_risk_score"] < 0:
        raise ValueError("Minimum risk score cannot be negative.")

    if CLASSIFIER_CONFIG["max_risk_score"] > 100:
        raise ValueError("Maximum risk score cannot exceed 100.")

    if CLASSIFIER_CONFIG["min_risk_score"] > CLASSIFIER_CONFIG["max_risk_score"]:
        raise ValueError("Minimum risk score cannot exceed maximum risk score.")

    registered_types = {
        data_type
        for category in SENSITIVE_CATEGORIES.values()
        for data_type in category
    }

    pattern_types = set(SENSITIVE_PATTERNS.keys())

    missing_patterns = registered_types - pattern_types

    if missing_patterns:
        raise ValueError(
            f"Missing detection patterns: {missing_patterns}"
        )

    return True


# ============================================================
# 6. COMPILE DETECTION PATTERNS
# ============================================================

def compile_detection_patterns():

    compiled = {}

    for data_type, details in SENSITIVE_PATTERNS.items():

        try:
            compiled[data_type] = re.compile(details["pattern"])

        except re.error as error:
            raise ValueError(
                f"Invalid regex pattern for {data_type}: {error}"
            )

    return compiled


COMPILED_PATTERNS = compile_detection_patterns()


# ============================================================
# 7. CREDIT CARD VALIDATION - LUHN ALGORITHM
# ============================================================

def is_valid_credit_card(value):

    digits = re.sub(r"\D", "", value)

    if not 13 <= len(digits) <= 19:
        return False

    total = 0
    reverse_digits = digits[::-1]

    for index, digit in enumerate(reverse_digits):

        number = int(digit)

        if index % 2 == 1:
            number *= 2

            if number > 9:
                number -= 9

        total += number

    return total % 10 == 0


# ============================================================
# 8. BANK ACCOUNT VALIDATION
# ============================================================

def is_valid_bank_account(value):

    cleaned = re.sub(r"[\s-]", "", value).upper()

    if cleaned.startswith("PK"):

        if not re.fullmatch(r"PK\d{2}[A-Z]{4}\d{16}", cleaned):
            return False

        rearranged = cleaned[4:] + cleaned[:4]

        converted = ""

        for character in rearranged:
            if character.isalpha():
                converted += str(ord(character) - 55)
            else:
                converted += character

        remainder = 0

        for digit in converted:
            remainder = (remainder * 10 + int(digit)) % 97

        return remainder == 1

    return 8 <= len(cleaned) <= 20 and cleaned.isdigit()


# ============================================================
# 9. DATE VALIDATION
# ============================================================

def is_valid_date(value):

    formats = [
        "%d/%m/%Y",
        "%d-%m-%Y",
        "%Y/%m/%d",
        "%Y-%m-%d"
    ]

    for date_format in formats:

        try:
            parsed_date = datetime.strptime(value, date_format)

            if parsed_date.year < 1900:
                return False

            if parsed_date.date() > datetime.now().date():
                return False

            return True

        except ValueError:
            continue

    return False


# ============================================================
# 10. IPV4 VALIDATION
# ============================================================

def get_ip_type(value):

    try:
        ip = ipaddress.ip_address(value)

        if ip.is_private:
            return "Private"

        if ip.is_loopback:
            return "Loopback"

        if ip.is_global:
            return "Public"

        return "Reserved"

    except ValueError:
        return None


# ============================================================
# 11. FINDING VALIDATION
# ============================================================

def validate_finding(data_type, value):

    if data_type == "Credit Card":
        return is_valid_credit_card(value)

    if data_type == "Bank Account":
        return is_valid_bank_account(value)

    if data_type == "Date of Birth":
        return is_valid_date(value)

    if data_type == "IPv4 Address":
        return get_ip_type(value) is not None

    if data_type == "CNIC":
        return bool(
            re.fullmatch(r"\d{5}-\d{7}-\d", value)
        )

    return bool(value.strip())


# ============================================================
# 12. EXTRACT MATCHED VALUE
# ============================================================

def extract_finding_value(data_type, match):

    if data_type in ["Password", "API Key"]:

        if match.lastindex:
            value = match.group(1)

            if value:
                return value, match.start(1), match.end(1)

        value = match.group(0)

        if data_type == "API Key" and value.upper().startswith("AKIA"):
            return value, match.start(), match.end()

    if data_type == "Bank Account":

        value = match.group(0)

        if ":" in value or "=" in value:
            value = re.split(r"[:=]", value, maxsplit=1)[-1].strip()

            start = match.end() - len(value)
            return value, start, start + len(value)

    return match.group(0), match.start(), match.end()


# ============================================================
# 13. POSITION TRACKING
# ============================================================

def get_text_position(text, index):

    line = text.count("\n", 0, index) + 1

    last_newline = text.rfind("\n", 0, index)

    column = index - last_newline

    return line, column


def add_position_details(finding, text):

    start_line, start_column = get_text_position(
        text, finding["start"]
    )

    end_line, end_column = get_text_position(
        text, finding["end"]
    )

    finding.update({
        "line": start_line,
        "column": start_column,
        "end_line": end_line,
        "end_column": end_column
    })

    return finding


# ============================================================
# 14. CONFIDENCE SCORING - NEW FEATURE
# ============================================================

def calculate_confidence(data_type, value, text=""):

    confidence_scores = {
        "CNIC": 0.99,
        "Email": 0.99,
        "Phone Number": 0.97,
        "Credit Card": 0.99,
        "Bank Account": 0.96,
        "Password": 0.95,
        "API Key": 0.96,
        "IPv4 Address": 0.99,
        "Date of Birth": 0.85,
        "Confidential Data": 0.85
    }

    confidence = confidence_scores.get(data_type, 0.80)

    context_keywords = {
        "CNIC": ["cnic", "identity number"],
        "Date of Birth": ["dob", "date of birth", "birth date"],
        "Password": ["password", "passwd", "pwd"],
        "API Key": ["api_key", "api key", "token", "secret"],
        "Bank Account": ["account number", "iban", "bank account"],
        "Credit Card": ["credit card", "card number"],
        "Email": ["email", "e-mail"],
        "Phone Number": ["phone", "mobile", "contact"]
    }

    # Check the nearby text rather than the entire document.
    value_position = text.find(value)

    if value_position != -1:

        context = text[
            max(0, value_position - 60):
            min(len(text), value_position + len(value) + 30)
        ].lower()

        keywords = context_keywords.get(data_type, [])

        if any(keyword in context for keyword in keywords):
            confidence += 0.02

    return round(min(confidence, 0.99), 2)


def get_confidence_level(confidence):

    if confidence >= 0.95:
        return "Very High"

    elif confidence >= 0.85:
        return "High"

    elif confidence >= 0.70:
        return "Medium"

    return "Low"


# ============================================================
# 15. BUILD FINDING
# ============================================================

def build_finding(data_type, value, start, end, text):

    category = SENSITIVE_PATTERNS[data_type]["category"]

    finding = {
        "type": data_type,
        "category": category,
        "value": value,
        "start": start,
        "end": end
    }

    if CLASSIFIER_CONFIG["enable_position_tracking"]:
        add_position_details(finding, text)

    if CLASSIFIER_CONFIG["enable_confidence_scores"]:

        confidence = calculate_confidence(
            data_type,
            value,
            text
        )

        finding["confidence"] = confidence

        finding["confidence_level"] = get_confidence_level(
            confidence
        )

    if data_type == "IPv4 Address":
        finding["ip_type"] = get_ip_type(value)

    return finding


# ============================================================
# 16. UNIFIED MATCHING ENGINE
# ============================================================

def find_sensitive_matches(text):

    findings = []

    for data_type, compiled_pattern in COMPILED_PATTERNS.items():

        for match in compiled_pattern.finditer(text):

            value, start, end = extract_finding_value(
                data_type,
                match
            )

            if not validate_finding(data_type, value):
                continue

            finding = build_finding(
                data_type,
                value,
                start,
                end,
                text
            )

            findings.append(finding)

    return findings


# ============================================================
# 17. DUPLICATE FINDING REMOVAL
# ============================================================

def remove_duplicate_findings(findings):

    unique_findings = {}

    for finding in findings:

        key = (
            finding["type"],
            finding["start"],
            finding["end"]
        )

        if key not in unique_findings:

            unique_findings[key] = finding

        else:

            existing = unique_findings[key]

            if finding.get("confidence", 0) > existing.get("confidence", 0):
                unique_findings[key] = finding

    return list(unique_findings.values())


# ============================================================
# 18. OVERLAPPING FINDINGS
# ============================================================

def find_overlapping_findings(findings):

    sorted_findings = sorted(
        findings,
        key=lambda item: item["start"]
    )

    overlapping = []

    for index, first in enumerate(sorted_findings):

        for second in sorted_findings[index + 1:]:

            if second["start"] >= first["end"]:
                break

            overlapping.append({
                "first_type": first["type"],
                "second_type": second["type"],
                "first_value": first["value"],
                "second_value": second["value"]
            })

    return overlapping


# ============================================================
# 19. CLASSIFY TEXT
# ============================================================

def classify_text(text):

    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    if not text.strip():
        return []

    findings = find_sensitive_matches(text)

    if CLASSIFIER_CONFIG["remove_duplicate_findings"]:
        findings = remove_duplicate_findings(findings)

    findings.sort(key=lambda item: item["start"])

    return findings


# ============================================================
# 20. INDIVIDUAL RISK ASSESSMENT
# ============================================================

def get_risk_level(score):

    if score >= 90:
        return "Critical"

    elif score >= 70:
        return "High"

    elif score >= 40:
        return "Medium"

    return "Low"


def calculate_risk(findings):

    risk_results = []

    for finding in findings:

        data_type = finding["type"]

        risk_score = RISK_LEVELS.get(data_type, 30)

        risk_results.append({
            **finding,
            "risk_score": risk_score,
            "risk_level": get_risk_level(risk_score)
        })

    return risk_results


# ============================================================
# 21. DOCUMENT RISK CALCULATION
# ============================================================

def calculate_document_risk(risk_results):

    if not risk_results:

        return {
            "risk_score": 0,
            "risk_level": "Low",
            "total_findings": 0
        }

    total_risk = sum(
        finding["risk_score"]
        for finding in risk_results
    )

    average_risk = round(
        total_risk / len(risk_results)
    )

    return {
        "risk_score": average_risk,
        "risk_level": get_risk_level(average_risk),
        "total_findings": len(risk_results)
    }


# ============================================================
# 22. CATEGORY SUMMARY
# ============================================================

def get_category_summary(findings):

    summary = {
        category: 0
        for category in SENSITIVE_CATEGORIES
    }

    for finding in findings:

        category = finding["category"]

        if category in summary:
            summary[category] += 1

    return summary


# ============================================================
# 23. COMPLETE CLASSIFICATION SUMMARY
# ============================================================

def get_classification_summary(text):

    findings = classify_text(text)

    risk_results = calculate_risk(findings)

    return {
        "findings": risk_results,
        "category_summary": get_category_summary(findings),
        "document_risk": calculate_document_risk(risk_results),
        "overlapping_findings": find_overlapping_findings(findings)
    }


# ============================================================
# 24. TESTING
# ============================================================

if __name__ == "__main__":

    print("Configuration Valid:", validate_classifier_configuration())

    sample_text = """
    Name: Test User
    CNIC: 35202-1234567-1
    Email: test.user123@gmail.com
    Email Again: test.user123@gmail.com
    Phone: 03001234567
    Password: MySecret123
    API Key: demo_api_key_123456789
    Private IP: 192.168.1.10
    Public IP: 8.8.8.8
    DOB: 15/08/2004
    CONFIDENTIAL
    INTERNAL USE ONLY
    """

    print("\nSENTINEL AI - CONFIDENCE SCORING TEST")
    print("=" * 55)

    summary = get_classification_summary(sample_text)

    print("\nDetected Findings:")

    for finding in summary["findings"]:
        print(finding)

    print("\nTotal Findings:")
    print(len(summary["findings"]))

    print("\nOverlapping Findings:")
    print(summary["overlapping_findings"])

    print("\nDocument Risk:")
    print(summary["document_risk"])

    print("\nCategory Summary:")
    print(summary["category_summary"])

    print("\nConfidence Summary:")

    for finding in summary["findings"]:
        print(
            finding["type"],
            "->",
            finding.get("confidence"),
            finding.get("confidence_level")
        )
