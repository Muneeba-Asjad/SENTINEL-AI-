
"""
SENTINEL AI - Central AI Integration Manager

Connects:
- Sensitive Data Classifier
- NLP Entity Recognition
- Duplicate Detection
- Risk Assessment
- Explainable AI
- Smart Recommendations
- Sensitive Data Masking
"""

from ai_engine.classifier import (
    classify_text,
    calculate_risk,
    calculate_document_risk,
    get_category_statistics,
    generate_explainable_report
)

from ai_engine.nlp_recognition import recognize_entities

from ai_engine.duplicate_detection import (
    detect_duplicate_sensitive_data,
    generate_duplicate_summary
)

from ai_engine.risk_assessment import calculate_advanced_risk

from ai_engine.masking import mask_document

from ai_engine.recommendations import (
    generate_action_plan
)


def analyze_document(text, masking_strategy="type_specific",
                    enable_nlp=True):
    """
    Run the complete SENTINEL AI analysis pipeline.

    Args:
        text: Extracted document text.
        masking_strategy: full, partial or type_specific.
        enable_nlp: Enable optional spaCy NER.

    Returns:
        Complete structured analysis report.
    """

    if not isinstance(text, str):
        raise TypeError("Document text must be a string.")

    if not text.strip():
        raise ValueError("Document text is empty.")

    if masking_strategy not in (
        "full",
        "partial",
        "type_specific"
    ):
        raise ValueError("Invalid masking strategy.")

    # STEP 1: Sensitive data detection
    findings = classify_text(text)

    # STEP 2: Individual finding risk assessment
    assessed_findings = calculate_risk(findings)

    # STEP 3: Document risk assessment
    document_risk = calculate_document_risk(
        assessed_findings
    )

    # STEP 4: Advanced weighted risk analysis
    advanced_risk = calculate_advanced_risk(
        assessed_findings
    )

    # STEP 5: NLP entity recognition
    nlp_report = recognize_entities(
        text,
        use_spacy=enable_nlp
    )

    # STEP 6: Duplicate sensitive data detection
    duplicate_report = detect_duplicate_sensitive_data(
        text,
        findings
    )

    # STEP 7: Explainable AI report
    explainable_report = generate_explainable_report(
        assessed_findings,
        document_risk
    )

    # STEP 8: Smart recommendations
    action_plan = generate_action_plan(
        assessed_findings,
        document_risk
    )

    # STEP 9: Sensitive data masking
    masking_report = mask_document(
        text,
        findings,
        strategy=masking_strategy
    )

    # STEP 10: Category statistics
    category_statistics = get_category_statistics(
        assessed_findings
    )

    return {
        "system": "SENTINEL AI",
        "status": "Analysis Completed",

        "document": {
            "character_count": len(text),
            "word_count": len(text.split()),
            "line_count": len(text.splitlines())
        },

        "detection": {
            "total_findings": len(findings),
            "findings": assessed_findings
        },

        "risk_assessment": {
            "standard": document_risk,
            "advanced": advanced_risk
        },

        "nlp_analysis": nlp_report,

        "duplicate_analysis": duplicate_report,

        "explainable_ai": explainable_report,

        "recommendations": action_plan,

        "category_statistics": category_statistics,

        "masking": masking_report
    }


def print_analysis_summary(report):
    """Print a readable privacy-safe analysis summary."""

    print("\nSENTINEL AI - DOCUMENT ANALYSIS")
    print("=" * 50)

    print("Status:", report["status"])

    document = report["document"]

    print("\nDOCUMENT INFORMATION")
    print("Characters:", document["character_count"])
    print("Words:", document["word_count"])
    print("Lines:", document["line_count"])

    detection = report["detection"]

    print("\nSENSITIVE DATA DETECTION")
    print("Total Findings:", detection["total_findings"])

    standard = report["risk_assessment"]["standard"]
    advanced = report["risk_assessment"]["advanced"]

    print("\nRISK ASSESSMENT")
    print("Standard Risk:", standard)
    print("Advanced Risk Score:", advanced["risk_score"])
    print("Advanced Risk Level:", advanced["risk_level"])

    duplicates = report["duplicate_analysis"]

    print("\nDUPLICATE ANALYSIS")
    print(
        "Duplicate Groups:",
        duplicates["total_duplicate_groups"]
    )

    print("\nNLP ANALYSIS")
    print(
        "Total Entities:",
        report["nlp_analysis"]["total_entities"]
    )

    print("\nMASKING")
    print(
        "Total Masked:",
        report["masking"]["total_masked"]
    )

    print("\nRECOMMENDATIONS")
    print(report["recommendations"])

    print("\n" + "=" * 50)


if __name__ == "__main__":

    sample_document = """
    SENTINEL AI SECURITY TEST DOCUMENT

    Employee CNIC: 35202-1234567-1
    Email: test@gmail.com
    Phone: 03001234567
    Password: MySecret123

    Repeated CNIC: 35202-1234567-1
    """

    report = analyze_document(
        sample_document,
        masking_strategy="type_specific",
        enable_nlp=True
    )

    print_analysis_summary(report)

    print("\nMASKED DOCUMENT")
    print("-" * 50)
    print(report["masking"]["masked_text"])
