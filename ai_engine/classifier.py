
"""
SENTINEL AI - Sensitive Data Classification and Risk Analysis
Integrated features:
- Sensitive data detection and validation
- Confidence scoring and text position tracking
- Duplicate and overlap detection
- Password strength assessment
- Individual and document risk scoring
- Category and type statistics
- Explainable AI risk analysis and recommendations
"""

import re
import ipaddress
from datetime import datetime
from collections import Counter


# ============================================================
# 1. CONFIGURATION
# ============================================================

CLASSIFIER_CONFIG = {
    "min_risk_score": 0,
    "max_risk_score": 100,
    "enable_position_tracking": True,
    "enable_confidence_scores": True,
    "remove_duplicate_findings": True,
    "supported_language": "en",
}

SENSITIVE_CATEGORIES = {
    "Personal Identifiable Information": [
        "CNIC", "Date of Birth", "IPv4 Address"
    ],
    "Contact Information": [
        "Email", "Phone Number"
    ],
    "Financial Information": [
        "Credit Card", "Bank Account"
    ],
    "Credentials and Secrets": [
        "Password", "API Key"
    ],
    "Confidential Information": [
        "Confidential Data"
    ],
}

SENSITIVE_PATTERNS = {
    "CNIC": {
        "category": "Personal Identifiable Information",
        "pattern": r"(?<!\d)\d{5}-\d{7}-\d(?!\d)",
    },
    "Email": {
        "category": "Contact Information",
        "pattern": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    },
    "Phone Number": {
        "category": "Contact Information",
        "pattern": r"(?<!\d)(?:(?:\+92|0092|0)[\s-]?)?3\d{2}[\s-]?\d{7}(?!\d)",
    },
    "Credit Card": {
        "category": "Financial Information",
        "pattern": r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)",
    },
    "Bank Account": {
        "category": "Financial Information",
        "pattern": r"(?i)\bPK\d{2}[A-Z]{4}\d{16}\b|(?:account number|bank account)\s*[:= -]?\s*\d{8,20}",
    },
    "Password": {
        "category": "Credentials and Secrets",
        "pattern": r"""(?i)(?:password|passwd|pwd)\s*[:=]\s*["']?([^\s"']{4,})""",
    },
    "API Key": {
        "category": "Credentials and Secrets",
        "pattern": r"""(?i)(?:api[_ -]?key|access[_ -]?token|secret[_ -]?key|token)\s*[:=]\s*["']?([A-Za-z0-9_\-./+=]{8,})|(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])""",
    },
    "IPv4 Address": {
        "category": "Personal Identifiable Information",
        "pattern": r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])",
    },
    "Date of Birth": {
        "category": "Personal Identifiable Information",
        "pattern": r"(?<!\d)(?:\d{1,2}[/-]\d{1,2}[/-]\d{4}|\d{4}[/-]\d{1,2}[/-]\d{1,2})(?!\d)",
    },
    "Confidential Data": {
        "category": "Confidential Information",
        "pattern": r"(?i)\b(?:CONFIDENTIAL|INTERNAL USE ONLY|STRICTLY CONFIDENTIAL|TOP SECRET|PRIVATE INFORMATION)\b",
    },
}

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
    "Confidential Data": 85,
}

COMPILED_PATTERNS = {
    data_type: re.compile(details["pattern"])
    for data_type, details in SENSITIVE_PATTERNS.items()
}


# ============================================================
# 2. CONFIGURATION VALIDATION
# ============================================================

def validate_classifier_configuration():
    minimum = CLASSIFIER_CONFIG["min_risk_score"]
    maximum = CLASSIFIER_CONFIG["max_risk_score"]

    if not isinstance(minimum, int) or not isinstance(maximum, int):
        raise ValueError("Risk score limits must be integers.")

    if minimum < 0 or maximum > 100 or minimum > maximum:
        raise ValueError("Risk scores must remain between 0 and 100.")

    registered = {
        item
        for category in SENSITIVE_CATEGORIES.values()
        for item in category
    }

    missing = registered - set(SENSITIVE_PATTERNS)

    if missing:
        raise ValueError(f"Missing detection patterns: {missing}")

    return True


# ============================================================
# 3. DATA VALIDATION
# ============================================================

def is_valid_credit_card(value):
    digits = re.sub(r"\D", "", value)

    if not 13 <= len(digits) <= 19:
        return False

    total = 0

    for index, digit in enumerate(digits[::-1]):
        number = int(digit)

        if index % 2 == 1:
            number *= 2
            if number > 9:
                number -= 9

        total += number

    return total % 10 == 0


def is_valid_bank_account(value):
    cleaned = re.sub(r"[\s-]", "", value).upper()

    if cleaned.startswith("PK"):
        if not re.fullmatch(r"PK\d{2}[A-Z]{4}\d{16}", cleaned):
            return False

        rearranged = cleaned[4:] + cleaned[:4]
        converted = ""

        for char in rearranged:
            converted += str(ord(char) - 55) if char.isalpha() else char

        remainder = 0
        for digit in converted:
            remainder = (remainder * 10 + int(digit)) % 97

        return remainder == 1

    return cleaned.isdigit() and 8 <= len(cleaned) <= 20


def is_valid_date(value):
    formats = [
        "%d/%m/%Y", "%d-%m-%Y",
        "%Y/%m/%d", "%Y-%m-%d",
    ]

    for date_format in formats:
        try:
            parsed = datetime.strptime(value, date_format)

            return (
                parsed.year >= 1900
                and parsed.date() <= datetime.now().date()
            )
        except ValueError:
            continue

    return False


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
        return bool(re.fullmatch(r"\d{5}-\d{7}-\d", value))

    return bool(value.strip())


# ============================================================
# 4. EXTRACT MATCHED VALUES
# ============================================================

def extract_finding_value(data_type, match):
    if data_type in ("Password", "API Key"):
        if match.lastindex:
            value = match.group(1)
            if value:
                return value, match.start(1), match.end(1)

        value = match.group(0)
        return value, match.start(), match.end()

    if data_type == "Bank Account":
        value = match.group(0)

        if ":" in value or "=" in value:
            value = re.split(r"[:=]", value, maxsplit=1)[-1].strip()
            start = match.end() - len(value)
            return value, start, start + len(value)

        digit_match = re.search(r"\d{8,20}$", value)

        if digit_match:
            value = digit_match.group(0)
            start = match.end() - len(value)
            return value, start, start + len(value)

    return match.group(0), match.start(), match.end()


# ============================================================
# 5. POSITION TRACKING
# ============================================================

def get_text_position(text, index):
    line = text.count("\n", 0, index) + 1
    last_newline = text.rfind("\n", 0, index)
    column = index - last_newline

    return line, column


def add_position_details(finding, text):
    start_line, start_column = get_text_position(text, finding["start"])
    end_line, end_column = get_text_position(text, finding["end"])

    finding.update({
        "line": start_line,
        "column": start_column,
        "end_line": end_line,
        "end_column": end_column,
    })

    return finding


# ============================================================
# 6. CONFIDENCE SCORING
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
        "Confidential Data": 0.85,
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
        "Phone Number": ["phone", "mobile", "contact"],
    }

    position = text.find(value)

    if position != -1:
        context = text[
            max(0, position - 60):
            min(len(text), position + len(value) + 30)
        ].lower()

        keywords = context_keywords.get(data_type, [])

        if any(keyword in context for keyword in keywords):
            confidence += 0.02

    return round(min(confidence, 0.99), 2)


def get_confidence_level(confidence):
    if confidence >= 0.95:
        return "Very High"
    if confidence >= 0.85:
        return "High"
    if confidence >= 0.70:
        return "Medium"

    return "Low"


# ============================================================
# 7. BUILD AND DETECT FINDINGS
# ============================================================

def build_finding(data_type, value, start, end, text):
    finding = {
        "type": data_type,
        "category": SENSITIVE_PATTERNS[data_type]["category"],
        "value": value,
        "start": start,
        "end": end,
    }

    if CLASSIFIER_CONFIG["enable_position_tracking"]:
        add_position_details(finding, text)

    if CLASSIFIER_CONFIG["enable_confidence_scores"]:
        confidence = calculate_confidence(data_type, value, text)
        finding["confidence"] = confidence
        finding["confidence_level"] = get_confidence_level(confidence)

    if data_type == "IPv4 Address":
        finding["ip_type"] = get_ip_type(value)

    return finding


def find_sensitive_matches(text):
    findings = []

    for data_type, pattern in COMPILED_PATTERNS.items():
        for match in pattern.finditer(text):
            value, start, end = extract_finding_value(data_type, match)

            if not validate_finding(data_type, value):
                continue

            findings.append(
                build_finding(data_type, value, start, end, text)
            )

    return findings


# ============================================================
# 8. DUPLICATE AND OVERLAP DETECTION
# ============================================================

def remove_duplicate_findings(findings):
    unique = {}

    for finding in findings:
        key = (
            finding["type"],
            finding["start"],
            finding["end"],
        )

        if key not in unique:
            unique[key] = finding
        elif finding.get("confidence", 0) > unique[key].get("confidence", 0):
            unique[key] = finding

    return list(unique.values())


def find_overlapping_findings(findings):
    ordered = sorted(findings, key=lambda item: item["start"])
    overlapping = []

    for index, first in enumerate(ordered):
        for second in ordered[index + 1:]:
            if second["start"] >= first["end"]:
                break

            overlapping.append({
                "first_type": first["type"],
                "second_type": second["type"],
                "first_value": first["value"],
                "second_value": second["value"],
            })

    return overlapping


# ============================================================
# 9. MAIN CLASSIFICATION FUNCTION
# ============================================================

def classify_text(text):
    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    if not text.strip():
        return []

    findings = find_sensitive_matches(text)

    if CLASSIFIER_CONFIG["remove_duplicate_findings"]:
        findings = remove_duplicate_findings(findings)

    return sorted(findings, key=lambda item: item["start"])


# ============================================================
# 10. PASSWORD STRENGTH ASSESSMENT
# ============================================================

def assess_password_strength(password):
    issues = []

    if len(password) < 8:
        issues.append("Password is shorter than 8 characters.")

    if not re.search(r"[A-Z]", password):
        issues.append("Password has no uppercase letters.")

    if not re.search(r"[a-z]", password):
        issues.append("Password has no lowercase letters.")

    if not re.search(r"\d", password):
        issues.append("Password has no numbers.")

    if not re.search(r"[^A-Za-z0-9]", password):
        issues.append("Password has no special characters.")

    common_passwords = [
        "password", "password123", "12345678",
        "admin123", "qwerty123",
    ]

    if password.lower() in common_passwords:
        issues.append("Password matches a common weak password.")

    if issues:
        return {"strength": "Weak", "issues": issues}

    return {
        "strength": "Strong",
        "issues": ["Password meets the basic complexity checks."],
    }


# ============================================================
# 11. RISK LEVEL CLASSIFICATION
# ============================================================

def get_risk_level(score):
    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"

    return "Low"


# ============================================================
# 12. INDIVIDUAL RISK ASSESSMENT
# ============================================================

def calculate_finding_risk(finding):
    data_type = finding["type"]
    base_score = RISK_LEVELS.get(data_type, 30)
    risk_score = base_score

    risk_factors = [
        f"Sensitive data type: {data_type}",
        f"Base severity score: {base_score}",
    ]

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

    if data_type == "Password":
        result = assess_password_strength(finding["value"])
        finding["password_strength"] = result["strength"]
        finding["password_issues"] = result["issues"]

        if result["strength"] == "Weak":
            risk_score += 5
            risk_factors.append(
                "Weak password increases credential security risk."
            )
        else:
            risk_factors.append(
                "Password passes basic complexity checks; exposure remains critical."
            )

    if data_type == "API Key":
        risk_score += 5
        risk_factors.append(
            "Exposed API key or token may allow unauthorized access."
        )

        if finding["value"].startswith("AKIA"):
            risk_factors.append(
                "AWS access key identifier format detected."
            )

    if data_type in ("Credit Card", "Bank Account"):
        risk_factors.append(
            "Financial information requires protection against unauthorized use."
        )

    if data_type == "Confidential Data":
        risk_factors.append(
            "Confidential content may expose internal organizational information."
        )

    minimum = CLASSIFIER_CONFIG["min_risk_score"]
    maximum = CLASSIFIER_CONFIG["max_risk_score"]
    risk_score = max(minimum, min(maximum, risk_score))

    return {
        "risk_score": risk_score,
        "risk_level": get_risk_level(risk_score),
        "risk_factors": risk_factors,
    }


def calculate_risk(findings):
    results = []

    for finding in findings:
        assessment = calculate_finding_risk(finding)
        results.append({**finding, **assessment})

    return results


# ============================================================
# 13. DOCUMENT RISK CALCULATION
# ============================================================

def calculate_document_risk(risk_results):
    if not risk_results:
        return {
            "risk_score": 0,
            "risk_level": "Low",
            "total_findings": 0,
            "highest_individual_risk": 0,
            "average_risk": 0,
            "critical_findings": 0,
            "high_findings": 0,
            "risk_factors": [
                "No sensitive information was detected."
            ],
        }

    scores = [
        max(0, min(100, int(item.get("risk_score", 0))))
        for item in risk_results
    ]

    highest_risk = max(scores)
    average_risk = round(sum(scores) / len(scores))

    weights = {
        "Critical": 2.0,
        "High": 1.5,
        "Medium": 1.0,
        "Low": 0.75,
    }

    weighted_total = 0
    total_weight = 0

    for finding, score in zip(risk_results, scores):
        level = finding.get("risk_level", get_risk_level(score))
        weight = weights.get(level, 1.0)
        weighted_total += score * weight
        total_weight += weight

    weighted_average = (
        weighted_total / total_weight if total_weight else 0
    )

    total_findings = len(risk_results)
    critical_count = sum(score >= 90 for score in scores)
    high_count = sum(70 <= score < 90 for score in scores)

    volume_component = min(100, max(0, total_findings - 1) * 10)
    critical_component = min(100, critical_count * 25)

    combined_score = (
        highest_risk * 0.40
        + weighted_average * 0.35
        + volume_component * 0.15
        + critical_component * 0.10
    )

    combined_score = max(combined_score, weighted_average)

    if critical_count:
        combined_score = max(combined_score, 90)
    elif high_count:
        combined_score = max(combined_score, 70)

    minimum = CLASSIFIER_CONFIG["min_risk_score"]
    maximum = CLASSIFIER_CONFIG["max_risk_score"]

    document_score = round(
        max(minimum, min(maximum, combined_score))
    )

    factors = [
        f"Highest individual finding risk: {highest_risk}/100.",
        f"Severity-weighted average risk: {round(weighted_average)}/100.",
        f"Total sensitive findings: {total_findings}.",
        f"Finding-volume contribution: {round(volume_component * 0.15, 1)} points.",
        f"Critical findings detected: {critical_count}.",
    ]

    if critical_count:
        factors.append(
            "At least one Critical finding was detected; document risk is therefore Critical."
        )
    elif high_count:
        factors.append(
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
        "risk_factors": factors,
        "calculation_method": (
            "Highest risk + severity-weighted average + "
            "finding volume + critical finding impact"
        ),
    }


# ============================================================
# 14. CATEGORY SUMMARY AND STATISTICS
# ============================================================

def get_category_summary(findings):
    summary = {category: 0 for category in SENSITIVE_CATEGORIES}

    for finding in findings:
        category = finding.get("category")

        if category in summary:
            summary[category] += 1

    return summary


def get_category_statistics(findings):
    category_counts = Counter(
        finding.get("category", "Uncategorized")
        for finding in findings
    )

    type_counts = Counter(
        finding.get("type", "Unknown")
        for finding in findings
    )

    total = len(findings)

    category_statistics = {
        category: {
            "total_findings": count,
            "percentage": round((count / total) * 100, 2) if total else 0,
        }
        for category, count in category_counts.items()
    }

    type_statistics = {
        data_type: {
            "total_findings": count,
            "percentage": round((count / total) * 100, 2) if total else 0,
        }
        for data_type, count in type_counts.items()
    }

    most_common_category = (
        category_counts.most_common(1)[0]
        if category_counts else (None, 0)
    )

    most_common_type = (
        type_counts.most_common(1)[0]
        if type_counts else (None, 0)
    )

    return {
        "total_findings": total,
        "category_statistics": category_statistics,
        "type_statistics": type_statistics,
        "most_common_category": most_common_category[0],
        "most_common_category_count": most_common_category[1],
        "most_common_type": most_common_type[0],
        "most_common_type_count": most_common_type[1],
    }


# ============================================================
# 15. EXPLAINABLE AI - GUIDANCE DATABASE
# ============================================================

TYPE_EXPLANATIONS = {
    "CNIC": {
        "impact": "Exposed CNIC information may lead to identity theft or identity fraud.",
        "actions": [
            "Mask the CNIC before sharing the document.",
            "Restrict access to authorized users only.",
            "Store the original document securely.",
        ],
    },
    "Email": {
        "impact": "Exposed email addresses may be used for phishing or spam.",
        "actions": [
            "Mask email addresses in public documents.",
            "Avoid sharing email lists publicly.",
        ],
    },
    "Phone Number": {
        "impact": "Exposed phone numbers may lead to spam, phishing, or social engineering.",
        "actions": [
            "Mask phone numbers before external sharing.",
            "Limit access to contact information.",
        ],
    },
    "Password": {
        "impact": "An exposed password may allow unauthorized access to an account or system.",
        "actions": [
            "Change the exposed password immediately.",
            "Never store passwords in plain text.",
            "Use a password manager and enable multi-factor authentication.",
        ],
    },
    "API Key": {
        "impact": "An exposed API key may allow unauthorized access to connected services.",
        "actions": [
            "Revoke and regenerate the exposed API key.",
            "Store secrets in environment variables or a secrets manager.",
            "Never publish API keys in source code.",
        ],
    },
    "Credit Card": {
        "impact": "Exposed card information may enable unauthorized financial transactions.",
        "actions": [
            "Mask card numbers in documents.",
            "Contact the card issuer if actual card details were exposed.",
            "Restrict access to payment information.",
        ],
    },
    "Bank Account": {
        "impact": "Exposed bank account information may increase financial fraud risks.",
        "actions": [
            "Mask account numbers before sharing.",
            "Share financial information only through secure channels.",
        ],
    },
    "Date of Birth": {
        "impact": "Date of birth can help attackers impersonate individuals or answer identity checks.",
        "actions": [
            "Remove unnecessary birth dates from shared documents.",
            "Mask dates of birth where full values are not required.",
        ],
    },
    "IPv4 Address": {
        "impact": "An exposed IP address may reveal network infrastructure information.",
        "actions": [
            "Avoid publishing internal network addresses.",
            "Review firewall and network access rules.",
        ],
    },
    "Confidential Data": {
        "impact": "Exposed confidential content may reveal internal or organizational information.",
        "actions": [
            "Restrict document access.",
            "Remove or mask confidential sections before sharing.",
            "Use encrypted storage and secure sharing channels.",
        ],
    },
}

DEFAULT_GUIDANCE = {
    "impact": "Exposed sensitive information may create privacy or security risks.",
    "actions": [
        "Review the detected information.",
        "Mask sensitive values before sharing.",
        "Restrict access to authorized users.",
    ],
}


def _safe_score(value):
    try:
        return max(0, min(100, round(float(value))))
    except (TypeError, ValueError):
        return 0


def _mask_value(value):
    if value is None:
        return "[REDACTED]"

    value = str(value).strip()

    if not value:
        return "[REDACTED]"

    if len(value) <= 4:
        return "*" * len(value)

    return value[:2] + ("*" * min(len(value) - 2, 8))


def explain_finding_risk(finding):
    """Explain why one detected finding is risky without exposing its full value."""

    data_type = str(finding.get("type", "Unknown"))
    category = finding.get("category", "Uncategorized")
    score = _safe_score(finding.get("risk_score", 0))
    severity = finding.get("risk_level") or get_risk_level(score)

    try:
        confidence = round(float(finding.get("confidence", 0)), 2)
    except (TypeError, ValueError):
        confidence = 0.0

    guidance = TYPE_EXPLANATIONS.get(data_type, DEFAULT_GUIDANCE)

    reasons = [
        f"Detected sensitive data type: {data_type}.",
        f"Risk score is {score}/100.",
        f"Detection confidence is {confidence}.",
    ]

    for factor in finding.get("risk_factors", []):
        if isinstance(factor, str) and factor not in reasons:
            reasons.append(factor)

    if finding.get("password_strength"):
        reasons.append(
            f"Password strength assessment: {finding['password_strength']}."
        )

    for issue in finding.get("password_issues", []):
        reasons.append(f"Password issue: {issue}")

    return {
        "type": data_type,
        "category": category,
        "masked_value": _mask_value(finding.get("value")),
        "risk_score": score,
        "risk_level": severity,
        "confidence": confidence,
        "why_risky": reasons,
        "impact": guidance["impact"],
        "recommended_actions": list(guidance["actions"]),
    }


def explain_document_risk(findings, document_risk=None):
    """Generate a document-level explainable risk report."""

    explanations = [
        explain_finding_risk(finding)
        for finding in findings
        if isinstance(finding, dict)
    ]

    scores = [item["risk_score"] for item in explanations]

    if document_risk is None:
        document_score = (
            round(sum(scores) / len(scores)) if scores else 0
        )
    elif isinstance(document_risk, dict):
        document_score = _safe_score(
            document_risk.get(
                "risk_score",
                document_risk.get("document_risk_score", 0),
            )
        )
    else:
        document_score = _safe_score(document_risk)

    document_level = get_risk_level(document_score)

    severity_counts = {
        "Low": 0,
        "Medium": 0,
        "High": 0,
        "Critical": 0,
    }

    for item in explanations:
        level = item["risk_level"]
        if level in severity_counts:
            severity_counts[level] += 1

    explanations.sort(
        key=lambda item: item["risk_score"],
        reverse=True,
    )

    recommendations = []

    for item in explanations:
        for action in item["recommended_actions"]:
            if action not in recommendations:
                recommendations.append(action)

    if not explanations:
        recommendations.append(
            "No sensitive findings were detected. Continue secure document handling."
        )

    summaries = {
        "Critical": (
            "Critical risk detected. Immediate protection and "
            "access restriction are recommended."
        ),
        "High": (
            "High risk detected. Review findings and apply "
            "security controls promptly."
        ),
        "Medium": (
            "Medium risk detected. Review sensitive information "
            "and apply appropriate protection."
        ),
        "Low": (
            "Low risk detected. Continue routine monitoring "
            "and secure document handling."
        ),
    }

    return {
        "document_risk_score": document_score,
        "document_risk_level": document_level,
        "summary": summaries[document_level],
        "total_findings": len(explanations),
        "severity_counts": severity_counts,
        "top_risks": explanations[:5],
        "finding_explanations": explanations,
        "recommended_actions": recommendations,
    }


def generate_explainable_report(findings, document_risk=None):
    """Generate a readable text report."""

    report = explain_document_risk(findings, document_risk)

    lines = [
        "SENTINEL AI - EXPLAINABLE RISK REPORT",
        "=" * 55,
        f"Document Risk Score: {report['document_risk_score']}/100",
        f"Document Risk Level: {report['document_risk_level']}",
        f"Total Findings: {report['total_findings']}",
        "",
        "RISK EXPLANATION",
        "-" * 55,
        report["summary"],
        "",
        "SEVERITY DISTRIBUTION",
        "-" * 55,
    ]

    for level, count in report["severity_counts"].items():
        lines.append(f"{level}: {count}")

    lines.extend(["", "DETECTED RISKS", "-" * 55])

    for index, item in enumerate(
        report["finding_explanations"], start=1
    ):
        lines.extend([
            f"{index}. {item['type']}",
            f"   Category: {item['category']}",
            f"   Masked Value: {item['masked_value']}",
            f"   Risk: {item['risk_score']}/100 ({item['risk_level']})",
            f"   Impact: {item['impact']}",
            "   Reasons:",
        ])

        for reason in item["why_risky"]:
            lines.append(f"     - {reason}")

        lines.append("   Recommended Actions:")

        for action in item["recommended_actions"]:
            lines.append(f"     - {action}")

        lines.append("")

    lines.extend([
        "DOCUMENT-LEVEL RECOMMENDATIONS",
        "-" * 55,
    ])

    for action in report["recommended_actions"]:
        lines.append(f"- {action}")

    return "\n".join(lines)


# ============================================================
# 16. COMPLETE CLASSIFICATION SUMMARY
# ============================================================

def get_classification_summary(text):
    findings = classify_text(text)
    risk_results = calculate_risk(findings)
    document_risk = calculate_document_risk(risk_results)

    explainable_analysis = explain_document_risk(
        risk_results,
        document_risk,
    )

    return {
        "findings": risk_results,
        "category_summary": get_category_summary(findings),
        "category_statistics": get_category_statistics(findings),
        "document_risk": document_risk,
        "overlapping_findings": find_overlapping_findings(findings),
        "explainable_analysis": explainable_analysis,
    }


# ============================================================
# 17. TESTING
# ============================================================

if __name__ == "__main__":

    print("Configuration Valid:", validate_classifier_configuration())

    sample_text = """
    CNIC: 35202-1234567-1
    Email: test.user123@gmail.com
    Phone: 03001234567
    Password: MySecret123
    API Key: demo_api_key_123456789
    Private IP: 192.168.1.10
    Public IP: 8.8.8.8
    DOB: 15/08/2004
    CONFIDENTIAL
    INTERNAL USE ONLY
    """

    summary = get_classification_summary(sample_text)

    print("\nSENTINEL AI - CLASSIFICATION AND RISK ANALYSIS")
    print("=" * 60)

    print("\nDetected Findings:")
    for finding in summary["findings"]:
        print(finding)

    print("\nDocument Risk:")
    print(summary["document_risk"])

    print("\nCategory Summary:")
    print(summary["category_summary"])

    print("\nCategory Statistics:")
    print(summary["category_statistics"])

    print("\nExplainable AI Report:")
    print(
        generate_explainable_report(
            summary["findings"],
            summary["document_risk"],
        )
    )
