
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


# Validate credit card using Luhn Algorithm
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


# Validate Pakistan IBAN using MOD-97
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


# Validate bank account candidates
def is_valid_bank_account(value, iban=None):

    if iban:
        return is_valid_iban(iban)

    digits = re.sub(r"\D", "", value)

    return 10 <= len(digits) <= 20


# Validate IPv4 address
def is_valid_ipv4(address):

    try:
        ipaddress.IPv4Address(address)
        return True

    except ipaddress.AddressValueError:
        return False


# Identify IPv4 address type
def get_ip_type(address):

    ip = ipaddress.IPv4Address(address)

    if ip.is_loopback:
        return "Loopback"

    elif ip.is_private:
        return "Private"

    elif ip.is_global:
        return "Public"

    return "Reserved or Special Purpose"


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


# Extract password value
def extract_password(match):

    for group in match.groups():

        if group is not None:
            return group

    return None


# Extract API key or token value
def extract_api_key(match):

    for group_name in ["assigned", "aws", "github", "bearer"]:

        value = match.group(group_name)

        if value is not None:
            return value

    return None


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


# Detect sensitive information
def classify_text(text):

    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    findings = []

    for label, details in SENSITIVE_PATTERNS.items():

        pattern = details["pattern"]

        for match in re.finditer(pattern, text):

            value = match.group()
            start = match.start()
            end = match.end()

            # Extract bank account value
            if label == "Bank Account":

                if match.group("value") is not None:
                    value = match.group("value")
                    start, end = match.span("value")

                elif match.group("iban") is not None:
                    value = match.group("iban")
                    start, end = match.span("iban")

                if not is_valid_bank_account(
                    value,
                    iban=match.group("iban")
                ):
                    continue

            # Extract password value
            if label == "Password":

                value = extract_password(match)

                if not value:
                    continue

                start = match.start() + match.group().rfind(value)
                end = start + len(value)

            # Extract API key or token
            if label == "API Key":

                value = extract_api_key(match)

                if not value:
                    continue

                start = match.start() + match.group().rfind(value)
                end = start + len(value)

            # Validate credit card
            if label == "Credit Card":

                if not is_valid_credit_card(value):
                    continue

            # Validate IPv4
            if label == "IPv4 Address":

                if not is_valid_ipv4(value):
                    continue

            # Validate date
            if label == "Date of Birth":

                if not is_valid_date(value):
                    continue

            finding = {
                "type": label,
                "category": details["category"],
                "value": value,
                "start": start,
                "end": end
            }

            if label == "IPv4 Address":
                finding["ip_type"] = get_ip_type(value)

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
    CNIC: 35202-1234567-1
    Email: test.user123@gmail.com
    Phone: 03001234567
    DOB: 15/08/2004

    Password: MySecret123
    API_KEY: demo_api_key_123456789

    Private IP: 192.168.1.10

    Document Status: CONFIDENTIAL
    STRICTLY CONFIDENTIAL
    INTERNAL USE ONLY
    RESTRICTED
    CLASSIFIED
    DO NOT DISTRIBUTE
    PRIVATE DOCUMENT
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
