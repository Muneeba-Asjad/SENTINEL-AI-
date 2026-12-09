
"""
SENTINEL AI - Detection Benchmark Evaluator

Runs the real SENTINEL AI classifier against multiple datasets.
Compares detection metrics and identifies weak categories.
"""

from ai_engine.classifier_accuracy import evaluate_classifier_dataset


def _safe_number(value, default=0):
    """Convert a value to a finite number safely."""
    try:
        number = float(value)
        if number != number or number in (float("inf"), float("-inf")):
            return default
        return number
    except (TypeError, ValueError):
        return default


def _find_metric(metrics, aliases):
    """Read a metric while supporting common key naming styles."""
    if not isinstance(metrics, dict):
        return 0

    normalized = {
        str(key).strip().lower().replace(" ", "_"): value
        for key, value in metrics.items()
    }

    for alias in aliases:
        key = alias.strip().lower().replace(" ", "_")
        if key in normalized:
            return _safe_number(normalized[key])

    return 0


def _get_micro_metrics(evaluation):
    """Extract TP, FP and FN from the accuracy evaluator result."""
    metrics = evaluation.get("micro_average", {})

    if not isinstance(metrics, dict):
        metrics = {}

    return {
        "true_positive": _find_metric(
            metrics, ["true_positive", "tp"]
        ),
        "false_positive": _find_metric(
            metrics, ["false_positive", "fp"]
        ),
        "false_negative": _find_metric(
            metrics, ["false_negative", "fn"]
        ),
    }


def _calculate_metrics(tp, fp, fn):
    """Calculate precision, recall and F1 score."""
    precision = tp / (tp + fp) * 100 if tp + fp else 0
    recall = tp / (tp + fn) * 100 if tp + fn else 0

    f1_score = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0
    )

    return {
        "true_positive": int(tp),
        "false_positive": int(fp),
        "false_negative": int(fn),
        "precision": round(precision, 2),
        "recall": round(recall, 2),
        "f1_score": round(f1_score, 2),
    }


def _validate_suites(suites):
    """Validate benchmark suite input."""
    if not isinstance(suites, list):
        raise ValueError("Benchmark suites must be provided as a list.")

    if not suites:
        raise ValueError("At least one benchmark suite is required.")

    names = set()

    for index, suite in enumerate(suites):
        if not isinstance(suite, dict):
            raise ValueError(f"Suite at index {index} must be a dictionary.")

        name = suite.get("name")
        dataset = suite.get("dataset")

        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"Suite at index {index} needs a valid name.")

        if name.strip().casefold() in names:
            raise ValueError(f"Duplicate benchmark suite name: {name}")

        names.add(name.strip().casefold())

        if not isinstance(dataset, list) or not dataset:
            raise ValueError(
                f"Dataset for suite '{name}' must be a non-empty list."
            )


def run_detection_benchmark(suites, weak_f1_threshold=80):
    """
    Evaluate multiple datasets using the real SENTINEL AI classifier.

    Expected format:
    [
        {
            "name": "Basic PII Dataset",
            "dataset": [
                {
                    "text": "Email: test@example.com",
                    "expected": [
                        {"type": "Email", "start": 7, "end": 23}
                    ]
                }
            ]
        }
    ]
    """
    _validate_suites(suites)

    threshold = _safe_number(weak_f1_threshold, 80)

    if not 0 <= threshold <= 100:
        raise ValueError("Weak F1 threshold must be between 0 and 100.")

    suite_results = []
    total_tp = 0
    total_fp = 0
    total_fn = 0
    weak_categories = []

    for suite in suites:
        name = suite["name"].strip()

        evaluation = evaluate_classifier_dataset(suite["dataset"])

        if not isinstance(evaluation, dict):
            raise ValueError(
                f"Invalid evaluation result for suite '{name}'."
            )

        counts = _get_micro_metrics(evaluation)

        total_tp += counts["true_positive"]
        total_fp += counts["false_positive"]
        total_fn += counts["false_negative"]

        category_metrics = evaluation.get("category_metrics", {})

        if isinstance(category_metrics, dict):
            for category, metrics in category_metrics.items():
                if not isinstance(metrics, dict):
                    continue

                f1 = _find_metric(
                    metrics, ["f1_score", "f1", "f1_score_percent"]
                )

                if f1 < threshold:
                    weak_categories.append({
                        "suite": name,
                        "category": str(category),
                        "f1_score": round(f1, 2),
                        "reason": "F1 score is below the configured threshold.",
                    })

        overview = evaluation.get("overview", {})

        suite_results.append({
            "name": name,
            "documents": _find_metric(
                overview, ["total_documents", "documents"]
            ),
            "expected_entities": _find_metric(
                overview, ["total_expected_entities", "expected_entities"]
            ),
            "predicted_entities": _find_metric(
                overview, ["total_predicted_entities", "predicted_entities"]
            ),
            "metrics": _calculate_metrics(
                counts["true_positive"],
                counts["false_positive"],
                counts["false_negative"],
            ),
            "category_metrics": category_metrics,
            "privacy_safe": evaluation.get("privacy_safe", False) is True,
        })

    overall_metrics = _calculate_metrics(total_tp, total_fp, total_fn)

    return {
        "benchmark_name": "SENTINEL AI Detection Benchmark",
        "total_suites": len(suite_results),
        "total_documents": sum(
            item["documents"] for item in suite_results
        ),
        "overall_metrics": overall_metrics,
        "suite_results": suite_results,
        "weak_f1_threshold": threshold,
        "weak_categories": weak_categories,
        "privacy_safe": all(
            item["privacy_safe"] for item in suite_results
        ),
        "disclaimer": (
            "Benchmark results depend on the supplied test datasets. "
            "They do not guarantee real-world detection accuracy."
        ),
    }


def print_benchmark_report(result):
    """Print a readable benchmark report without sensitive text."""
    if not isinstance(result, dict):
        raise ValueError("Benchmark result must be a dictionary.")

    print("\nSENTINEL AI - DETECTION BENCHMARK")
    print("=" * 55)

    print(f"Total Suites: {result.get('total_suites', 0)}")
    print(f"Total Documents: {result.get('total_documents', 0)}")

    print("\nOVERALL PERFORMANCE")
    print("-" * 55)

    metrics = result.get("overall_metrics", {})

    for key in (
        "true_positive",
        "false_positive",
        "false_negative",
        "precision",
        "recall",
        "f1_score",
    ):
        print(f"{key.replace('_', ' ').title()}: {metrics.get(key, 0)}")

    print("\nDATASET COMPARISON")
    print("-" * 55)

    for suite in result.get("suite_results", []):
        suite_metrics = suite.get("metrics", {})
        print(f"\nDataset: {suite.get('name', 'Unknown')}")
        print(f"Documents: {suite.get('documents', 0)}")
        print(f"Precision: {suite_metrics.get('precision', 0)}%")
        print(f"Recall: {suite_metrics.get('recall', 0)}%")
        print(f"F1 Score: {suite_metrics.get('f1_score', 0)}%")

    print("\nWEAK DETECTION CATEGORIES")
    print("-" * 55)

    weak_categories = result.get("weak_categories", [])

    if not weak_categories:
        print("No weak categories identified.")
    else:
        for item in weak_categories:
            print(
                f"{item['suite']} - {item['category']}: "
                f"F1 {item['f1_score']}%"
            )

    print(f"\nPrivacy Safe: {result.get('privacy_safe', False)}")
    print(result.get("disclaimer", ""))
    print("=" * 55)


if __name__ == "__main__":
    basic_text = "CNIC: 35202-1234567-1"
    email_text = "Email: test.user@gmail.com"

    suites = [
        {
            "name": "CNIC Dataset",
            "dataset": [
                {
                    "text": basic_text,
                    "expected": [
                        {
                            "type": "CNIC",
                            "start": basic_text.index("35202"),
                            "end": basic_text.index("35202") + len(
                                "35202-1234567-1"
                            ),
                        }
                    ],
                }
            ],
        },
        {
            "name": "Email Dataset",
            "dataset": [
                {
                    "text": email_text,
                    "expected": [
                        {
                            "type": "Email",
                            "start": email_text.index("test.user"),
                            "end": email_text.index("test.user") + len(
                                "test.user@gmail.com"
                            ),
                        }
                    ],
                }
            ],
        },
    ]

    report = run_detection_benchmark(suites)
    print_benchmark_report(report)
