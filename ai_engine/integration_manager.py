
"""
SENTINEL AI - Central AI Integration Manager

Connects:
- Sensitive Data Classifier
- NLP Entity Recognition
- Duplicate Detection
- Standard and Advanced Risk Assessment
- Explainable AI
- Smart Recommendations
- Sensitive Data Masking
- Detection Confidence Analysis
- Detection Error Analysis
- AI Detection Benchmarking
- Performance Monitoring
"""

import time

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
from ai_engine.recommendations import generate_action_plan

from ai_engine.confidence_analyzer import analyze_detection_confidence
from ai_engine.detection_error_analyzer import analyze_detection_errors
from ai_engine.benchmark_evaluator import run_detection_benchmark

from ai_engine.performance_monitor import (
    start_monitoring,
    get_memory_usage,
    record_performance
)


def _analyze_document(
    text,
    masking_strategy="type_specific",
    enable_nlp=True,
    expected_entities=None,
    benchmark_suites=None
):
    """Run the complete SENTINEL AI analysis pipeline."""

    if not isinstance(text, str):
        raise TypeError("Document text must be a string.")

    if not text.strip():
        raise ValueError("Document text is empty.")

    if masking_strategy not in ("full", "partial", "type_specific"):
        raise ValueError("Invalid masking strategy.")

    if expected_entities is not None and not isinstance(
        expected_entities, list
    ):
        raise TypeError("Expected entities must be a list.")

    if benchmark_suites is not None and not isinstance(
        benchmark_suites, list
    ):
        raise TypeError("Benchmark suites must be a list.")

    # STEP 1: Sensitive data detection
    findings = classify_text(text)

    if not isinstance(findings, list):
        raise ValueError("Classifier returned invalid findings.")

    # STEP 2: Individual finding risk assessment
    assessed_findings = calculate_risk(findings)

    # STEP 3: Document risk assessment
    document_risk = calculate_document_risk(assessed_findings)

    # STEP 4: Advanced weighted risk analysis
    advanced_risk = calculate_advanced_risk(assessed_findings)

    # STEP 5: NLP entity recognition
    nlp_report = recognize_entities(text, use_spacy=enable_nlp)

    # STEP 6: Duplicate detection
    duplicate_report = detect_duplicate_sensitive_data(text, findings)

    # STEP 7: Explainable AI
    explainable_report = generate_explainable_report(
        assessed_findings, document_risk
    )

    # STEP 8: Recommendations
    action_plan = generate_action_plan(assessed_findings, document_risk)

    # STEP 9: Sensitive data masking
    masking_report = mask_document(
        text, findings, strategy=masking_strategy
    )

    # STEP 10: Category statistics
    category_statistics = get_category_statistics(assessed_findings)

    # STEP 11: Detection confidence
    confidence_report = analyze_detection_confidence(text)

    # STEP 12: Optional detection error analysis
    error_report = None

    if expected_entities is not None:
        error_report = analyze_detection_errors([
            {"text": text, "expected": expected_entities}
        ])

    # STEP 13: Optional benchmarking
    benchmark_report = None

    if benchmark_suites is not None:
        benchmark_report = run_detection_benchmark(benchmark_suites)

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
        "masking": masking_report,
        "confidence_analysis": confidence_report,
        "detection_error_analysis": error_report,
        "benchmark_analysis": benchmark_report,

        "integration_status": {
            "classifier": True,
            "nlp": True,
            "risk_assessment": True,
            "duplicate_detection": True,
            "explainable_ai": True,
            "recommendations": True,
            "masking": True,
            "confidence_analysis": True,
            "error_analysis": error_report is not None,
            "benchmark_analysis": benchmark_report is not None,
            "performance_monitor": True
        }
    }


def analyze_document(
    text,
    masking_strategy="type_specific",
    enable_nlp=True,
    expected_entities=None,
    benchmark_suites=None
):
    """
    Run document analysis and record execution time and memory usage.
    Failed analyses are recorded before the original exception is raised.
    """

    start_monitoring()
    start_time = time.perf_counter()

    try:
        report = _analyze_document(
            text=text,
            masking_strategy=masking_strategy,
            enable_nlp=enable_nlp,
            expected_entities=expected_entities,
            benchmark_suites=benchmark_suites
        )

        execution_time = time.perf_counter() - start_time
        memory = get_memory_usage()

        performance_record = record_performance(
            operation="document_analysis",
            execution_time=execution_time,
            status="success",
            memory_usage=memory
        )

        report["performance"] = {
            "execution_time_seconds": performance_record[
                "execution_time_seconds"
            ],
            "memory_usage": memory,
            "status": "success"
        }

        return report

    except Exception:
        execution_time = time.perf_counter() - start_time

        record_performance(
            operation="document_analysis",
            execution_time=execution_time,
            status="failed",
            memory_usage=get_memory_usage()
        )

        raise


def print_analysis_summary(report):
    """Print a readable summary without raw sensitive values."""

    if not isinstance(report, dict):
        raise ValueError("Analysis report must be a dictionary.")

    print("\nSENTINEL AI - DOCUMENT ANALYSIS")
    print("=" * 55)

    print("Status:", report.get("status", "Unknown"))

    document = report.get("document", {})
    print("\nDOCUMENT INFORMATION")
    print("Characters:", document.get("character_count", 0))
    print("Words:", document.get("word_count", 0))
    print("Lines:", document.get("line_count", 0))

    detection = report.get("detection", {})
    print("\nSENSITIVE DATA DETECTION")
    print("Total Findings:", detection.get("total_findings", 0))

    risk = report.get("risk_assessment", {})
    advanced = risk.get("advanced", {})

    print("\nRISK ASSESSMENT")
    print("Standard Risk:", risk.get("standard"))
    print("Advanced Risk Score:", advanced.get("risk_score"))
    print("Advanced Risk Level:", advanced.get("risk_level"))

    duplicates = report.get("duplicate_analysis", {})
    print("\nDUPLICATE ANALYSIS")
    print("Duplicate Groups:", duplicates.get("total_duplicate_groups", 0))

    nlp = report.get("nlp_analysis", {})
    print("\nNLP ANALYSIS")
    print("Total Entities:", nlp.get("total_entities", 0))

    masking = report.get("masking", {})
    print("\nMASKING")
    print("Total Masked:", masking.get("total_masked", 0))

    confidence = report.get("confidence_analysis", {})
    print("\nDETECTION CONFIDENCE")
    print("Average Confidence:", confidence.get("average_confidence"))
    print("Scored Findings:", confidence.get("scored_findings", 0))

    error_report = report.get("detection_error_analysis")
    print("\nDETECTION ERROR ANALYSIS")

    if error_report is None:
        print("Not performed - expected labels not provided.")
    else:
        print("False Positives:", error_report.get("false_positive_count", 0))
        print("False Negatives:", error_report.get("false_negative_count", 0))

    benchmark = report.get("benchmark_analysis")
    print("\nBENCHMARK ANALYSIS")

    if benchmark is None:
        print("Not performed - benchmark datasets not provided.")
    else:
        metrics = benchmark.get("overall_metrics", {})
        print("Total Suites:", benchmark.get("total_suites", 0))
        print("Precision:", metrics.get("precision", 0))
        print("Recall:", metrics.get("recall", 0))
        print("F1 Score:", metrics.get("f1_score", 0))

    # STEP 14: Performance report
    performance = report.get("performance", {})
    print("\nPERFORMANCE MONITORING")
    print(
        "Execution Time:",
        performance.get("execution_time_seconds", 0),
        "seconds"
    )
    print("Memory Usage:", performance.get("memory_usage", {}))
    print("Performance Status:", performance.get("status", "Unavailable"))

    print("\nRECOMMENDATIONS")
    print(report.get("recommendations"))

    print("\nINTEGRATION STATUS")
    for module, active in report.get("integration_status", {}).items():
        print(f"{module}: {'Active' if active else 'Not enabled'}")

    print("\n" + "=" * 55)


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
    print("-" * 55)
    print(report["masking"]["masked_text"])
