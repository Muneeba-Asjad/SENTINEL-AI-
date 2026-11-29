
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
        "pattern": r"(?i)\bPK\d{2}[A-Z]{4}\d{16}\b|(?:account number|bank account)\s*[:= -]?\s*\d{8,20}"
    },

    "Password": {
        "category": "Credentials and Secrets",
        "pattern": r"""(?i)(?:password|passwd|pwd)\s*[:=]\s*["']?([^\s"']{4,})"""
    },

    "API Key": {
        "category": "Credentials and Secrets",
        "pattern": r"""(?i)(?:api[_ -]?key|access[_ -]?token|secret[_ -]?key|token)\s*[:=]\s*["']?([A-Za-z0-9_\-./+=]{8,})|(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])"""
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
# 4. BASE RISK SCORES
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

    minimum = CLASSIFIER_CONFIG["min_risk_score"]
    maximum = CLASSIFIER_CONFIG["max_risk_score"]

    if not isinstance(minimum, int) or not isinstance(maximum, int):
        raise ValueError("Risk score limits must be integers.")

    if minimum < 0 or maximum > 100:
        raise ValueError("Risk scores must remain between 0 and 100.")

    if minimum > maximum:
        raise ValueError("Minimum risk cannot exceed maximum risk.")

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

    return cleaned.isdigit() and 8 <= len(cleaned) <= 20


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

        if ip.is_loopback:
            return "Loopback"

        if ip.is_private:
            return "Private"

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

        if value.lower().startswith(("account number", "bank account")):

            digit_match = re.search(r"\d{8,20}$", value)

            if digit_match:
                value = digit_match.group(0)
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
# 14. CONFIDENCE SCORING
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
# 20. PASSWORD STRENGTH ASSESSMENT - NEW
# ============================================================

def assess_password_strength(password):

    factors = []

    if len(password) < 8:
        factors.append("Password is shorter than 8 characters.")

    if not re.search(r"[A-Z]", password):
        factors.append("Password has no uppercase letters.")

    if not re.search(r"[a-z]", password):
        factors.append("Password has no lowercase letters.")

    if not re.search(r"\d", password):
        factors.append("Password has no numbers.")

    if not re.search(r"[^A-Za-z0-9]", password):
        factors.append("Password has no special characters.")

    common_passwords = [
        "password",
        "password123",
        "12345678",
        "admin123",
        "qwerty123"
    ]

    if password.lower() in common_passwords:
        factors.append("Password matches a common weak password.")

    if factors:
        return {
            "strength": "Weak",
            "issues": factors
        }

    return {
        "strength": "Strong",
        "issues": ["Password meets the basic complexity checks."]
    }


# ============================================================
# 21. INDIVIDUAL RISK ASSESSMENT - NEW
# ============================================================

def calculate_finding_risk(finding):

    data_type = finding["type"]

    base_score = RISK_LEVELS.get(data_type, 30)

    risk_score = base_score

    risk_factors = [
        f"Sensitive data type: {data_type}",
        f"Base severity score: {base_score}"
    ]

    # Confidence-based adjustment
    confidence = finding.get("confidence", 1.0)

    if confidence < 0.85:
        risk_score -= 5
        risk_factors.append(
            "Lower detection confidence reduced the risk score by 5."
        )

    else:
        risk_factors.append(
            f"Detection confidence is {confidence:.2f}."
        )

    # Public and private IP assessment
    if data_type == "IPv4 Address":

        ip_type = finding.get("ip_type")

        if ip_type == "Public":
            risk_score += 10
            risk_factors.append(
                "Public IP address may expose network infrastructure."
            )

        elif ip_type == "Private":
            risk_score -= 5
            risk_factors.append(
                "Private IP address has comparatively lower external exposure."
            )

        elif ip_type == "Loopback":
            risk_score -= 10
            risk_factors.append(
                "Loopback IP is restricted to the local system."
            )

        elif ip_type == "Reserved":
            risk_factors.append(
                "Reserved IP address requires additional review."
            )

    # Password strength assessment
    if data_type == "Password":

        password_result = assess_password_strength(
            finding["value"]
        )

        finding["password_strength"] = password_result["strength"]

        finding["password_issues"] = password_result["issues"]

        if password_result["strength"] == "Weak":
            risk_score += 5

            risk_factors.append(
                "Weak password increases credential security risk."
            )

        else:
            risk_factors.append(
                "Password passes basic complexity checks; exposure remains critical."
            )

    # API key exposure
    if data_type == "API Key":

        risk_score += 5

        risk_factors.append(
            "Exposed API key or token may allow unauthorized access."
        )

        if finding["value"].startswith("AKIA"):
            risk_factors.append(
                "AWS access key identifier format detected."
            )

    # Financial information
    if data_type in ["Credit Card", "Bank Account"]:

        risk_factors.append(
            "Financial information requires protection against unauthorized use."
        )

    # Confidential information
    if data_type == "Confidential Data":

        risk_factors.append(
            "Confidential content may expose internal organizational information."
        )

    # Keep score within configured limits
    minimum = CLASSIFIER_CONFIG["min_risk_score"]
    maximum = CLASSIFIER_CONFIG["max_risk_score"]

    risk_score = max(minimum, min(maximum, risk_score))

    return {
        "risk_score": risk_score,
        "risk_level": get_risk_level(risk_score),
        "risk_factors": risk_factors
    }


# ============================================================
# 22. RISK LEVEL CLASSIFICATION
# ============================================================

def get_risk_level(score):

    if score >= 90:
        return "Critical"

    elif score >= 70:
        return "High"

    elif score >= 40:
        return "Medium"

    return "Low"


# ============================================================
# 23. CALCULATE RISK FOR ALL FINDINGS
# ============================================================

def calculate_risk(findings):

    risk_results = []

    for finding in findings:

        risk_assessment = calculate_finding_risk(finding)

        result = {
            **finding,
            **risk_assessment
        }

        risk_results.append(result)

    return risk_results


# ============================================================
# 24. DOCUMENT RISK CALCULATION
# ============================================================

def calculate_document_risk(risk_results):
    """
    Calculate an overall document risk score using:
    - Highest individual finding risk
    - Severity-weighted average risk
    - Number of detected findings
    - Number of Critical findings

    Critical/High findings also establish minimum document severity so that
    a dangerous single finding is not hidden by a low average.
    """

    if not risk_results:
        return {
            "risk_score": 0,
            "risk_level": "Low",
            "total_findings": 0,
            "highest_individual_risk": 0,
            "average_risk": 0,
            "critical_findings": 0,
            "high_findings": 0,
            "risk_factors": ["No sensitive information was detected."]
        }

    scores = [
        max(0, min(100, int(item.get("risk_score", 0))))
        for item in risk_results
    ]

    highest_risk = max(scores)
    average_risk = round(sum(scores) / len(scores))

    # Higher-severity findings contribute more to the weighted average.
    severity_weights = {
        "Critical": 2.0,
        "High": 1.5,
        "Medium": 1.0,
        "Low": 0.75
    }

    weighted_total = 0.0
    total_weight = 0.0

    for finding, score in zip(risk_results, scores):
        level = finding.get("risk_level", get_risk_level(score))
        weight = severity_weights.get(level, 1.0)
        weighted_total += score * weight
        total_weight += weight

    weighted_average = (
        weighted_total / total_weight if total_weight else 0
    )

    total_findings = len(risk_results)
    critical_count = sum(
        1 for score in scores if score >= 90
    )
    high_count = sum(
        1 for score in scores if 70 <= score < 90
    )

    # Finding volume adds up to 15 points; Critical findings add up to 10.
    volume_component = min(100, max(0, total_findings - 1) * 10)
    critical_component = min(100, critical_count * 25)

    combined_score = (
        highest_risk * 0.40
        + weighted_average * 0.35
        + volume_component * 0.15
        + critical_component * 0.10
    )

    # The combined score must not fall below its severity-weighted average.
    combined_score = max(combined_score, weighted_average)

    # A Critical or High finding must not be hidden by a low document average.
    if critical_count:
        combined_score = max(combined_score, 90)
    elif high_count:
        combined_score = max(combined_score, 70)

    minimum = CLASSIFIER_CONFIG["min_risk_score"]
    maximum = CLASSIFIER_CONFIG["max_risk_score"]
    document_score = round(max(minimum, min(maximum, combined_score)))

    risk_factors = [
        f"Highest individual finding risk: {highest_risk}/100.",
        f"Severity-weighted average risk: {round(weighted_average)}/100.",
        f"Total sensitive findings: {total_findings}.",
        f"Finding-volume contribution: {round(volume_component * 0.15, 1)} points.",
        f"Critical findings detected: {critical_count}."
    ]

    if critical_count:
        risk_factors.append(
            "At least one Critical finding was detected; document risk is therefore Critical."
        )
    elif high_count:
        risk_factors.append(
            "At least one High finding was detected; document risk cannot be lower than High."
        )

    return {
        "risk_score": document_score,
        "risk_level": get_risk_level(document_score),
        "total_findings": total_findings,
        "highest_individual_risk": highest_risk,
        "average_risk": average_risk,
        "weighted_average_risk": round(weighted_average),
        "critical_findings": critical_count,
        "high_findings": high_count,
        "risk_factors": risk_factors,
        "calculation_method": "Highest risk + severity-weighted average + finding volume + critical finding impact"
    }


# ============================================================
# 25. CATEGORY SUMMARY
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
# 26. COMPLETE CLASSIFICATION SUMMARY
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
# 27. TESTING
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

    print("\nSENTINEL AI - INDIVIDUAL RISK ASSESSMENT")
    print("=" * 60)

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

    print("\nIndividual Risk Factors:")

    for finding in summary["findings"]:

        print("\nType:", finding["type"])
        print("Risk Score:", finding["risk_score"])
        print("Risk Level:", finding["risk_level"])

        for factor in finding["risk_factors"]:
            print(" -", factor)

        if finding["type"] == "Password":
            print("Password Strength:", finding["password_strength"])
            print("Password Issues:", finding["password_issues"])
