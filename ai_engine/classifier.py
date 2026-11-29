
import re
import ipaddress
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


# Detection patterns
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

    "Bank Account": {
        "category": "Financial Information",
        "pattern": r"(?i)\b(?:(?:bank\s+account|account\s+number|account\s+no\.?)\s*[:#=-]?\s*(?P<value>\d(?:[\s-]?\d){9,19})|(?P<iban>PK\d{2}[A-Z]{4}\d{16}))\b"
    },

    "Password": {
        "category": "Credentials and Secrets",
        "pattern": r"""(?i)\b(?:password|passwd|pwd|db_password|user_password|admin_password)\b\s*[:=]\s*(?:"([^"]+)"|'([^']+)'|([^\s,;]+))"""
    },

    "API Key": {
        "category": "Credentials and Secrets",
        "pattern": r"""(?ix)
        \b(?:
            (?:api[_-]?key|secret[_-]?key|access[_-]?token|
               aws_secret_access_key|aws_access_key_id)
            \b\s*[:=]\s*["']?(?P<assigned>[A-Za-z0-9_./+=-]{8,})
            |
            (?P<aws>AKIA[0-9A-Z]{16})
            |
            (?P<github>gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})
            |
            bearer\s+(?P<bearer>[A-Za-z0-9._~+/=-]{12,})
        )"""
    },

    "IPv4 Address": {
        "category": "Personal Identifiable Information",
        "pattern": r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"
    },

    "Confidential Data": {
        "category": "Confidential Information",
        "pattern": r"(?i)\b(?:strictly\s+confidential|highly\s+confidential|confidential|internal\s+use\s+only|restricted|classified|do\s+not\s+distribute|private\s+document)\b"
    },

    "Date of Birth": {
        "category": "Personal Identifiable Information",
        "pattern": r"(?<!\d)(?:\d{1,2}[-/]\d{1,2}[-/]\d{4}|\d{4}-\d{2}-\d{2})(?!\d)"
    }
}


# Risk scores
RISK_LEVELS = {
    "CNIC": 90,
    "Credit Card": 95,
    "Bank Account": 90,
    "Password": 100,
    "API Key": 100,
    "Email": 45,
    "Phone Number": 50,
    "IPv4 Address": 60,
    "Confidential Data": 85,
    "Date of Birth": 70
}


# Validate classifier configuration
def validate_classifier_configuration():

    errors = []

    defined_categories = set(SENSITIVE_CATEGORIES.keys())

    for label, details in SENSITIVE_PATTERNS.items():

        category = details.get("category")

        if category not in defined_categories:
            errors.append(
                f"{label}: Undefined category '{category}'"
            )

        elif label not in SENSITIVE_CATEGORIES[category]:
            errors.append(
                f"{label}: Not registered in category '{category}'"
            )

        if "pattern" not in details:
            errors.append(
                f"{label}: Missing detection pattern"
            )

    for category, labels in SENSITIVE_CATEGORIES.items():

        for label in labels:

            if label not in SENSITIVE_PATTERNS:
                errors.append(
                    f"{label}: Registered in '{category}' "
                    "but no detection pattern exists"
                )

    if errors:
        raise ValueError(
            "Classifier configuration validation failed:\n"
            + "\n".join(errors)
        )

    return True


# Compile patterns once
def compile_detection_patterns():

    compiled_patterns = {}

    for label, details in SENSITIVE_PATTERNS.items():

        try:
            compiled_patterns[label] = re.compile(
                details["pattern"]
            )

        except re.error as error:
            raise ValueError(
                f"Invalid detection pattern for {label}: {error}"
            ) from error

    return compiled_patterns


validate_classifier_configuration()
COMPILED_PATTERNS = compile_detection_patterns()


# Unified pattern matching engine
def find_sensitive_matches(text):

    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    for label, compiled_pattern in COMPILED_PATTERNS.items():

        for match in compiled_pattern.finditer(text):
            yield label, match


# Credit card validation
def is_valid_credit_card(number):

    if re.fullmatch(r"\d{5}-\d{7}-\d", number):
        return False

    digits = re.sub(r"\D", "", number)

    if not 13 <= len(digits) <= 19:
        return False

    total = 0

    for index, digit in enumerate(digits[::-1]):

        value = int(digit)

        if index % 2 == 1:
            value *= 2

            if value > 9:
                value -= 9

        total += value

    return total % 10 == 0


# Pakistan IBAN validation
def is_valid_iban(iban):

    iban = re.sub(r"\s+", "", iban).upper()

    if not re.fullmatch(r"PK\d{2}[A-Z]{4}\d{16}", iban):
        return False

    rearranged = iban[4:] + iban[:4]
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


# Bank account validation
def is_valid_bank_account(value, iban=None):

    if iban:
        return is_valid_iban(iban)

    digits = re.sub(r"\D", "", value)

    return 10 <= len(digits) <= 20


# IPv4 validation
def is_valid_ipv4(address):

    try:
        ipaddress.IPv4Address(address)
        return True

    except ipaddress.AddressValueError:
        return False


# IP address classification
def get_ip_type(address):

    ip = ipaddress.IPv4Address(address)

    if ip.is_loopback:
        return "Loopback"

    elif ip.is_private:
        return "Private"

    elif ip.is_global:
        return "Public"

    return "Reserved or Special Purpose"


# Date validation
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


# Password extraction
def extract_password(match):

    for group in match.groups():

        if group is not None:
            return group

    return None


# API key extraction
def extract_api_key(match):

    for group_name in ["assigned", "aws", "github", "bearer"]:

        value = match.group(group_name)

        if value is not None:
            return value

    return None


# Risk severity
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


# Extract sensitive value and original position
def extract_finding_value(label, match):

    value = match.group()
    start = match.start()
    end = match.end()

    if label == "Bank Account":

        if match.group("value") is not None:
            value = match.group("value")
            start, end = match.span("value")

        elif match.group("iban") is not None:
            value = match.group("iban")
            start, end = match.span("iban")

    elif label == "Password":

        value = extract_password(match)

        if value is None:
            return None

        start = match.start() + match.group().rfind(value)
        end = start + len(value)

    elif label == "API Key":

        value = extract_api_key(match)

        if value is None:
            return None

        start = match.start() + match.group().rfind(value)
        end = start + len(value)

    return {
        "value": value,
        "start": start,
        "end": end
    }


# Validate finding
def validate_finding(label, value, match):

    if label == "Credit Card":
        return is_valid_credit_card(value)

    if label == "Bank Account":
        return is_valid_bank_account(
            value,
            iban=match.group("iban")
        )

    if label == "IPv4 Address":
        return is_valid_ipv4(value)

    if label == "Date of Birth":
        return is_valid_date(value)

    return True


# Calculate line and column positions
def get_text_position(text, character_index):

    if not isinstance(text, str):
        raise TypeError("Text must be a string.")

    if not isinstance(character_index, int):
        raise TypeError("Character index must be an integer.")

    if not 0 <= character_index <= len(text):
        raise ValueError("Character index is outside the text.")

    line_number = text.count("\n", 0, character_index) + 1

    last_newline = text.rfind("\n", 0, character_index)

    column_number = character_index - last_newline

    return {
        "line": line_number,
        "column": column_number
    }


# Add exact location information to finding
def add_position_details(text, finding):

    start = finding["start"]
    end = finding["end"]

    start_position = get_text_position(text, start)
    end_position = get_text_position(text, end)

    finding["line"] = start_position["line"]
    finding["column"] = start_position["column"]

    finding["end_line"] = end_position["line"]
    finding["end_column"] = end_position["column"]

    return finding


# Build standardized finding
def build_finding(label, details, extracted, text):

    finding = {
        "type": label,
        "category": details["category"],
        "value": extracted["value"]
    }

    if CLASSIFIER_CONFIG["enable_position_tracking"]:

        finding["start"] = extracted["start"]
        finding["end"] = extracted["end"]

        finding = add_position_details(
            text,
            finding
        )

    if CLASSIFIER_CONFIG["enable_confidence_scores"]:
        finding["confidence"] = 0.95

    if label == "IPv4 Address":
        finding["ip_type"] = get_ip_type(extracted["value"])

    return finding


# Remove duplicate findings
def remove_duplicate_findings(findings):

    unique_findings = []
    seen = set()

    for finding in findings:

        key = (
            finding["type"],
            finding.get("start"),
            finding.get("end"),
            finding["value"]
        )

        if key not in seen:
            seen.add(key)
            unique_findings.append(finding)

    return unique_findings


# Main classification function
def classify_text(text):

    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    findings = []

    for label, match in find_sensitive_matches(text):

        details = SENSITIVE_PATTERNS[label]

        extracted = extract_finding_value(label, match)

        if extracted is None:
            continue

        if not validate_finding(
            label,
            extracted["value"],
            match
        ):
            continue

        finding = build_finding(
            label,
            details,
            extracted,
            text
        )

        findings.append(finding)

    if CLASSIFIER_CONFIG["remove_duplicate_findings"]:
        findings = remove_duplicate_findings(findings)

    if CLASSIFIER_CONFIG["enable_position_tracking"]:
        findings.sort(key=lambda item: item["start"])

    return findings


# Calculate risk
def calculate_risk(findings):

    if not isinstance(findings, list):
        raise TypeError("Findings must be provided as a list.")

    risk_results = []

    for finding in findings:

        result = finding.copy()

        score = RISK_LEVELS.get(
            result["type"],
            30
        )

        result["risk_score"] = score
        result["risk_level"] = get_risk_level(score)

        risk_results.append(result)

    return risk_results


# Calculate document risk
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


# Category statistics
def get_category_summary(findings):

    summary = {}

    for finding in findings:

        category = finding["category"]

        summary[category] = summary.get(category, 0) + 1

    return summary


# Complete classification summary
def get_classification_summary(text):

    findings = classify_text(text)

    risk_results = calculate_risk(findings)

    return {
        "findings": risk_results,
        "category_summary": get_category_summary(findings),
        "document_risk": calculate_document_risk(risk_results)
    }


# Test classifier
if __name__ == "__main__":

    sample_text = """SENTINEL AI TEST DOCUMENT

Name: Test User
CNIC: 35202-1234567-1
Email: test.user123@gmail.com
Phone: 03001234567

Account Password: MySecret123
API_KEY: demo_api_key_123456789

Private IP: 192.168.1.10
Public IP: 8.8.8.8

DOB: 15/08/2004

Document Status: CONFIDENTIAL
INTERNAL USE ONLY
"""

    print("Category Configuration:",
          validate_classifier_configuration())

    results = get_classification_summary(sample_text)

    print("\nSENTINEL AI - POSITION TRACKING TEST")
    print("=" * 50)

    for finding in results["findings"]:

        print(
            f"\nType: {finding['type']}"
            f"\nValue: {finding['value']}"
            f"\nStart: {finding.get('start')}"
            f"\nEnd: {finding.get('end')}"
            f"\nLine: {finding.get('line')}"
            f"\nColumn: {finding.get('column')}"
            f"\nEnd Line: {finding.get('end_line')}"
            f"\nEnd Column: {finding.get('end_column')}"
        )

    print("\nDocument Risk:")
    print(results["document_risk"])

    print("\nCategory Summary:")
    print(results["category_summary"])
