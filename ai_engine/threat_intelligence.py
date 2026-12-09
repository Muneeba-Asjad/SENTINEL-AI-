
"""
SENTINEL AI - Threat Intelligence Engine

Analyzes detected sensitive information and identifies
potential security threats using local rules.

No external API or internet connection required.
"""

import ipaddress
import re
from collections import Counter


THREAT_RULES = {
    "Password": {
        "severity": "High",
        "score": 80,
        "action": "Rotate the exposed password immediately."
    },
    "API Key": {
        "severity": "Critical",
        "score": 95,
        "action": "Revoke and regenerate the exposed API key."
    },
    "Credit Card": {
        "severity": "Critical",
        "score": 95,
        "action": "Mask the card number and restrict document access."
    },
    "Bank Account": {
        "severity": "High",
        "score": 85,
        "action": "Protect financial information and restrict access."
    },
    "CNIC": {
        "severity": "High",
        "score": 80,
        "action": "Mask identity information and limit access."
    },
    "Email": {
        "severity": "Medium",
        "score": 45,
        "action": "Avoid unnecessary exposure of email addresses."
    },
    "Phone Number": {
        "severity": "Medium",
        "score": 45,
        "action": "Mask phone numbers where they are not required."
    }
}


def identify_ip_threat(value):
    """Identify whether an IP address is public or private."""

    try:
        address = ipaddress.ip_address(str(value).strip())

        if address.is_loopback:
            return {
                "classification": "Loopback IP",
                "severity": "Low",
                "score": 10,
                "action": "Review local network references if unexpected."
            }

        if address.is_private:
            return {
                "classification": "Private IP",
                "severity": "Low",
                "score": 20,
                "action": "Review internal network information before sharing."
            }

        if not address.is_global:
            return {
                "classification": "Special Purpose IP",
                "severity": "Medium",
                "score": 40,
                "action": "Review the address before treating it as a public endpoint."
            }

        return {
            "classification": "Public IP",
            "severity": "Medium",
            "score": 50,
            "action": "Review whether exposing this public IP is necessary."
        }

    except ValueError:
        return None


def identify_aws_key(value):
    """Identify AWS access key ID format."""

    value = str(value).strip()

    if re.fullmatch(r"AKIA[0-9A-Z]{16}", value):
        return {
            "classification": "AWS Access Key ID",
            "severity": "Critical",
            "score": 100,
            "action": "Review AWS IAM activity and rotate affected credentials."
        }

    return None


def analyze_finding_threat(finding):
    """Analyze one finding without returning its original value."""

    if not isinstance(finding, dict):
        return None

    finding_type = str(
        finding.get("type", "Unknown")
    ).strip()

    value = finding.get("value", "")

    threat = THREAT_RULES.get(finding_type)

    result = {
        "finding_type": finding_type,
        "severity": "Low",
        "score": 10,
        "classification": "General Sensitive Information",
        "action": "Review the finding and apply suitable protection."
    }

    if threat:

        result.update({
            "severity": threat["severity"],
            "score": threat["score"],
            "classification": "Sensitive Data Exposure",
            "action": threat["action"]
        })

    if finding_type in {"IPv4 Address", "IP Address"}:

        ip_result = identify_ip_threat(value)

        if ip_result:
            result.update(ip_result)

    aws_result = identify_aws_key(value)

    if aws_result:

        result.update(aws_result)

        result["finding_type"] = "API Key"

    return result


def analyze_threat_intelligence(findings):
    """
    Analyze all findings and produce a threat intelligence report.

    Original sensitive values are never included in output.
    """

    if not isinstance(findings, list):
        raise TypeError("Findings must be a list.")

    threat_results = []

    for finding in findings:

        result = analyze_finding_threat(finding)

        if result:
            threat_results.append(result)

    if not threat_results:

        return {
            "status": "success",
            "total_analyzed": 0,
            "total_threats": 0,
            "threat_score": 0,
            "threat_level": "Low",
            "severity_summary": {},
            "threats": [],
            "recommendations": [
                "No findings were available for threat analysis."
            ]
        }

    severity_summary = Counter(
        item["severity"]
        for item in threat_results
    )

    threat_score = max(
        item["score"]
        for item in threat_results
    )

    if threat_score >= 90:
        threat_level = "Critical"
    elif threat_score >= 70:
        threat_level = "High"
    elif threat_score >= 40:
        threat_level = "Medium"
    else:
        threat_level = "Low"

    recommendations = list(dict.fromkeys(
        item["action"]
        for item in threat_results
    ))

    return {
        "status": "success",
        "total_analyzed": len(threat_results),
        "total_threats": sum(
            1 for item in threat_results
            if item["severity"] in {"Critical", "High"}
        ),
        "threat_score": threat_score,
        "threat_level": threat_level,
        "severity_summary": dict(severity_summary),
        "threats": threat_results,
        "recommendations": recommendations
    }


def print_threat_report(report):
    """Display threat intelligence results."""

    print("\nSENTINEL AI - THREAT INTELLIGENCE")
    print("=" * 55)

    print("Analyzed Findings:", report["total_analyzed"])
    print("High/Critical Threats:", report["total_threats"])
    print("Threat Score:", report["threat_score"])
    print("Threat Level:", report["threat_level"])

    for index, threat in enumerate(
        report["threats"],
        start=1
    ):

        print(f"\nThreat #{index}")
        print("-" * 35)

        print("Finding:", threat["finding_type"])
        print("Classification:", threat["classification"])
        print("Severity:", threat["severity"])
        print("Score:", threat["score"])
        print("Action:", threat["action"])

    print("\nRECOMMENDATIONS")

    for recommendation in report["recommendations"]:
        print("-", recommendation)


if __name__ == "__main__":

    from ai_engine.classifier import classify_text

    sample_text = """
    Password: MySecretPassword123
    API_KEY: AKIAIOSFODNN7EXAMPLE
    Server IP: 192.168.1.10
    Email: employee@example.com
    """

    findings = classify_text(sample_text)

    report = analyze_threat_intelligence(findings)

    print_threat_report(report)
