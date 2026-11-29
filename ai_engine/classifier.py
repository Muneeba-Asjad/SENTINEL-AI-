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

"CNIC": {
    "category": "Personal Identifiable Information",
    "pattern": r"(?<!\d)\d{5}-\d{7}-\d(?!\d)"
},
