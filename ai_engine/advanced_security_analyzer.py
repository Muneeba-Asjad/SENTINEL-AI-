
"""
SENTINEL AI - Advanced Security Analysis Engine

Combines existing AI security modules into one
advanced document analysis pipeline.
"""

from ai_engine.integration_manager import analyze_document
from ai_engine.exposure_analysis import analyze_document_exposure
from ai_engine.threat_intelligence import analyze_threat_intelligence
from ai_engine.context_analyzer import analyze_document_context


def analyze_advanced_document(
    text,
    masking_strategy="type_specific",
    enable_nlp=True
):
    """
    Run the complete advanced security analysis pipeline.

    Returns:
        Consolidated report containing detection, risk,
        exposure, threat intelligence and context analysis.
    """

    if not isinstance(text, str):
        raise TypeError("Document text must be a string.")

    if not text.strip():
        raise ValueError("Document text cannot be empty.")

    # Stage 1: Run the existing integrated AI engine
    base_analysis = analyze_document(
        text,
        masking_strategy=masking_strategy,
        enable_nlp=enable_nlp
    )

    if not isinstance(base_analysis, dict):
        raise RuntimeError("Base AI analysis returned an invalid result.")

    if base_analysis.get("status") == "error":
        raise RuntimeError(
            base_analysis.get("message", "Base analysis failed.")
        )

    findings = base_analysis.get("findings", [])

    if not isinstance(findings, list):
        raise RuntimeError("AI engine returned invalid findings.")

    # Stage 2: Exposure correlation
    exposure_analysis = analyze_document_exposure(
        text,
        findings
    )

    # Stage 3: Threat intelligence
    threat_analysis = analyze_threat_intelligence(
        findings
    )

    # Stage 4: Context analysis
    context_analysis = analyze_document_context(
        text,
        findings
    )

    # Stage 5: Consolidated security overview
    standard_risk = base_analysis.get(
        "document_risk", {}
    )

    advanced_risk = base_analysis.get(
        "advanced_risk", {}
    )

    result = {
        "system": "SENTINEL AI",
        "module": "Advanced Security Analysis Engine",
        "status": "success",

        "document_analysis": {
            "total_findings": len(findings),
            "standard_risk": standard_risk,
            "advanced_risk": advanced_risk
        },

        "exposure_analysis": exposure_analysis,

        "threat_intelligence": threat_analysis,

        "context_analysis": context_analysis,

        "existing_ai_analysis": base_analysis,

        "security_overview": {
            "exposure_alerts": exposure_analysis.get(
                "total_alerts", 0
            ),
            "high_critical_threats": threat_analysis.get(
                "total_threats", 0
            ),
            "contextual_findings": context_analysis.get(
                "findings_with_context", 0
            ),
            "recommendations": list(dict.fromkeys(
                threat_analysis.get("recommendations", [])
                + [
                    alert.get("recommendation", "")
                    for alert in exposure_analysis.get("alerts", [])
                    if alert.get("recommendation")
                ]
            ))
        }
    }

    return result


def print_advanced_report(report):
    """Display consolidated security analysis."""

    print("\nSENTINEL AI - ADVANCED SECURITY REPORT")
    print("=" * 60)

    print("Status:", report["status"])

    overview = report["security_overview"]

    print("\nSECURITY OVERVIEW")
    print("-" * 40)

    print(
        "Total Findings:",
        report["document_analysis"]["total_findings"]
    )

    print(
        "Exposure Alerts:",
        overview["exposure_alerts"]
    )

    print(
        "High/Critical Threats:",
        overview["high_critical_threats"]
    )

    print(
        "Contextual Findings:",
        overview["contextual_findings"]
    )

    print("\nTHREAT INTELLIGENCE")
    print("-" * 40)

    threat = report["threat_intelligence"]

    print("Threat Score:", threat["threat_score"])
    print("Threat Level:", threat["threat_level"])

    print("\nEXPOSURE ANALYSIS")
    print("-" * 40)

    exposure = report["exposure_analysis"]

    print("Exposure Score:", exposure["overall_score"])
    print("Exposure Severity:", exposure["overall_severity"])

    print("\nCONTEXT ANALYSIS")
    print("-" * 40)

    context = report["context_analysis"]

    print(
        "Findings With Context:",
        context["findings_with_context"]
    )

    print("\nSECURITY RECOMMENDATIONS")
    print("-" * 40)

    for recommendation in overview["recommendations"]:
        print("-", recommendation)


if __name__ == "__main__":

    sample_text = """
    Employee Security Record

    CNIC: 35202-1234567-1
    Email: employee@example.com
    Password: MySecretPassword123
    Credit Card: 4111111111111111
    Server IP: 192.168.1.10
    """

    try:
        report = analyze_advanced_document(sample_text)
        print_advanced_report(report)

    except Exception as error:
        print("\nAdvanced Analysis Failed!")
        print("Error:", error)
