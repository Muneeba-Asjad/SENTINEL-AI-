
"""
SENTINEL AI - Advanced Security Analyzer

Integrated modules:
1. Sensitive data detection
2. Standard and advanced risk assessment
3. Exposure correlation
4. Threat intelligence
5. Context analysis
6. DLP classification
7. Security input validation
8. Combined security recommendations
"""

from ai_engine.integration_manager import analyze_document

from ai_engine.exposure_analysis import (
    analyze_document_exposure
)

from ai_engine.threat_intelligence import (
    analyze_threat_intelligence
)

from ai_engine.context_analyzer import (
    analyze_document_context
)

from ai_engine.data_classification import (
    classify_document_sensitivity
)

from ai_engine.security_config import (
    validate_text_input
)


def analyze_advanced_document(
    text,
    masking_strategy="type_specific",
    enable_nlp=True
):
    """
    Perform complete advanced security analysis.

    Args:
        text (str): Extracted document text.
        masking_strategy (str): Masking strategy.
        enable_nlp (bool): Enable NLP entity recognition.

    Returns:
        dict: Complete security analysis.
    """

    # STEP 1: Validate input type
    if not isinstance(text, str):
        raise TypeError(
            "Document input must be a string."
        )

    # STEP 2: Validate document text
    validation = validate_text_input(text)

    if not validation["valid"]:
        raise ValueError(
            validation["reason"]
        )

    # STEP 3: Run existing AI pipeline
    base = analyze_document(
        text,
        masking_strategy=masking_strategy,
        enable_nlp=enable_nlp
    )

    if not isinstance(base, dict):
        raise RuntimeError(
            "Invalid response from base analysis engine."
        )

    if base.get("status") == "error":
        raise RuntimeError(
            base.get(
                "message",
                "Base document analysis failed."
            )
        )

    findings = base.get("findings", [])

    if not isinstance(findings, list):
        raise RuntimeError(
            "Invalid findings returned by analysis engine."
        )

    # STEP 4: Sensitive data exposure analysis
    exposure = analyze_document_exposure(
        text,
        findings
    )

    # STEP 5: Threat intelligence analysis
    threat = analyze_threat_intelligence(
        findings
    )

    # STEP 6: Context-based analysis
    context = analyze_document_context(
        text,
        findings
    )

    # STEP 7: DLP classification
    dlp = classify_document_sensitivity(
        text,
        findings
    )

    # STEP 8: Generate combined recommendations
    recommendations = []

    # Threat recommendations
    for item in threat.get("recommendations", []):
        if isinstance(item, str):
            recommendations.append(item)

    # Exposure recommendations
    for item in exposure.get("alerts", []):
        if (
            isinstance(item, dict)
            and item.get("recommendation")
        ):
            recommendations.append(
                item["recommendation"]
            )

    # DLP handling rules
    for item in dlp.get("handling_rules", []):
        if isinstance(item, str):
            recommendations.append(item)

    # DLP policy actions
    for item in dlp.get("policy_violations", []):
        if (
            isinstance(item, dict)
            and item.get("action_required")
        ):
            recommendations.append(
                item["action_required"]
            )

    # Remove duplicate recommendations
    recommendations = list(
        dict.fromkeys(recommendations)
    )

    # STEP 9: Build final analysis result
    result = {
        "system": "SENTINEL AI",

        "module": "Advanced Security Analysis",

        "status": "success",

        "input_validation": {
            "valid": True,
            "character_count": validation[
                "character_count"
            ]
        },

        "document_analysis": {
            "total_findings": len(findings),

            "standard_risk": base.get(
                "document_risk", {}
            ),

            "advanced_risk": base.get(
                "advanced_risk", {}
            )
        },

        "exposure_analysis": exposure,

        "threat_intelligence": threat,

        "context_analysis": context,

        "dlp_classification": dlp,

        "existing_ai_analysis": base,

        "security_overview": {
            "document_classification": dlp.get(
                "document_classification",
                "Unknown"
            ),

            "total_findings": len(findings),

            "exposure_alerts": exposure.get(
                "total_alerts",
                0
            ),

            "high_critical_threats": threat.get(
                "total_threats",
                0
            ),

            "contextual_findings": context.get(
                "findings_with_context",
                0
            ),

            "dlp_policy_violations": dlp.get(
                "total_policy_violations",
                0
            ),

            "recommendations": recommendations
        }
    }

    return result


def print_advanced_report(report):
    """
    Display consolidated security analysis.
    """

    if not isinstance(report, dict):
        raise TypeError(
            "Report must be a dictionary."
        )

    overview = report.get(
        "security_overview",
        {}
    )

    print("\n")
    print("=" * 55)
    print("       SENTINEL AI - ADVANCED SECURITY REPORT")
    print("=" * 55)

    print(
        "System:",
        report.get("system", "Unknown")
    )

    print(
        "Status:",
        report.get("status", "Unknown")
    )

    print(
        "Input Validated:",
        report.get(
            "input_validation", {}
        ).get("valid", False)
    )

    print(
        "Total Findings:",
        overview.get("total_findings", 0)
    )

    print(
        "Classification:",
        overview.get(
            "document_classification",
            "Unknown"
        )
    )

    print(
        "Exposure Alerts:",
        overview.get("exposure_alerts", 0)
    )

    print(
        "Threats:",
        overview.get("high_critical_threats", 0)
    )

    print(
        "Contextual Findings:",
        overview.get("contextual_findings", 0)
    )

    print(
        "DLP Policy Violations:",
        overview.get("dlp_policy_violations", 0)
    )

    print("\nSECURITY RECOMMENDATIONS")
    print("-" * 40)

    for recommendation in overview.get(
        "recommendations", []
    ):
        print("-", recommendation)

    print("\n" + "=" * 55)


if __name__ == "__main__":

    sample_text = """
    Employee Security Record

    CNIC: 35202-1234567-1
    Email: employee@example.com
    Password: MySecretPassword123
    Credit Card: 4111111111111111

    """

    try:
        analysis = analyze_advanced_document(
            sample_text,
            masking_strategy="type_specific",
            enable_nlp=True
        )

        print_advanced_report(analysis)

    except (ValueError, TypeError, RuntimeError) as error:
        print("\nSENTINEL AI ANALYSIS FAILED")
        print("Error:", error)
