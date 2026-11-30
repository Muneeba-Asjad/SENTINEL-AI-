
"""
SENTINEL AI - Advanced Security Analyzer
Integrated detection, risk, exposure, threat, context and DLP.
"""

from ai_engine.integration_manager import analyze_document
from ai_engine.exposure_analysis import analyze_document_exposure
from ai_engine.threat_intelligence import analyze_threat_intelligence
from ai_engine.context_analyzer import analyze_document_context
from ai_engine.data_classification import classify_document_sensitivity


def analyze_advanced_document(
    text,
    masking_strategy="type_specific",
    enable_nlp=True
):
    if not isinstance(text, str):
        raise TypeError("Document text must be a string.")

    if not text.strip():
        raise ValueError("Document text cannot be empty.")

    # 1. Existing AI pipeline
    base = analyze_document(
        text,
        masking_strategy=masking_strategy,
        enable_nlp=enable_nlp
    )

    if not isinstance(base, dict):
        raise RuntimeError("Invalid base analysis response.")

    if base.get("status") == "error":
        raise RuntimeError(
            base.get("message", "Base analysis failed.")
        )

    findings = base.get("findings", [])

    if not isinstance(findings, list):
        raise RuntimeError("Invalid findings returned by AI engine.")

    # 2. Exposure correlation
    exposure = analyze_document_exposure(text, findings)

    # 3. Threat intelligence
    threat = analyze_threat_intelligence(findings)

    # 4. Context analysis
    context = analyze_document_context(text, findings)

    # 5. DLP classification
    dlp = classify_document_sensitivity(text, findings)

    # 6. Combined recommendations
    recommendations = list(dict.fromkeys(
        threat.get("recommendations", [])
        + [
            item["recommendation"]
            for item in exposure.get("alerts", [])
            if item.get("recommendation")
        ]
        + dlp.get("handling_rules", [])
        + [
            item["action_required"]
            for item in dlp.get("policy_violations", [])
        ]
    ))

    return {
        "system": "SENTINEL AI",
        "module": "Advanced Security Analysis",
        "status": "success",

        "document_analysis": {
            "total_findings": len(findings),
            "standard_risk": base.get("document_risk", {}),
            "advanced_risk": base.get("advanced_risk", {})
        },

        "exposure_analysis": exposure,
        "threat_intelligence": threat,
        "context_analysis": context,
        "dlp_classification": dlp,

        "existing_ai_analysis": base,

        "security_overview": {
            "document_classification": dlp[
                "document_classification"
            ],
            "total_findings": len(findings),
            "exposure_alerts": exposure["total_alerts"],
            "high_critical_threats": threat["total_threats"],
            "contextual_findings": context[
                "findings_with_context"
            ],
            "dlp_policy_violations": dlp[
                "total_policy_violations"
            ],
            "recommendations": recommendations
        }
    }


def print_advanced_report(report):
    """Print consolidated security analysis."""

    overview = report["security_overview"]

    print("\nSENTINEL AI - ADVANCED SECURITY REPORT")
    print("=" * 55)

    print("Status:", report["status"])
    print("Total Findings:", overview["total_findings"])
    print("Classification:", overview["document_classification"])
    print("Exposure Alerts:", overview["exposure_alerts"])
    print("High/Critical Threats:", overview["high_critical_threats"])
    print("Contextual Findings:", overview["contextual_findings"])
    print("DLP Violations:", overview["dlp_policy_violations"])

    print("\nSECURITY RECOMMENDATIONS")

    for item in overview["recommendations"]:
        print("-", item)


if __name__ == "__main__":

    sample = """
    Employee Security Record
    CNIC: 35202-1234567-1
    Email: employee@example.com
    Password: MySecretPassword123
    Credit Card: 4111111111111111
    """

    try:
        result = analyze_advanced_document(sample)
        print_advanced_report(result)

    except Exception as error:
        print("Analysis failed:", error)
