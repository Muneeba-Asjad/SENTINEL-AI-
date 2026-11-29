import re
# Classifier Configuration
CLASSIFIER_CONFIG = {
    "min_risk_score": 0,
    "max_risk_score": 100,
    "enable_position_tracking": True,
    "enable_confidence_scores": True,
    "remove_duplicate_findings": True,
    "supported_language": "en"
}

# Sensitive Information Categories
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

# Sensitive Information Detection Patterns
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
        "pattern": r"(?<!\d)(?:\+92|0092|0)?3\d{2}[- ]?\d{7}(?!\d)"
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
        "pattern": r"\b(?:0?[1-9]|[12][0-9]|3[01])[-/](?:0?[1-9]|1[0-2])[-/](?:19|20)\d{2}\b"
    }
}
