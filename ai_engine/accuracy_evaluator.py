
"""
SENTINEL AI - Detection Accuracy Evaluator

Evaluates sensitive-data detection using labelled ground-truth
entities and predicted entities.

Matching is based on exact entity type and character offsets.
Raw sensitive values are never included in evaluation reports.
"""

from collections import defaultdict
from datetime import datetime, timezone


def _validate_entities(entities, field_name):
    """Validate and normalize entity records."""

    if not isinstance(entities, list):
        raise TypeError(f"{field_name} must be a list.")

    normalized = set()

    for entity in entities:
        if not isinstance(entity, dict):
            raise ValueError(
                f"Every item in {field_name} must be a dictionary."
            )

        entity_type = entity.get("type", entity.get("category"))
        start = entity.get("start")
        end = entity.get("end")

        if not isinstance(entity_type, str) or not entity_type.strip():
            raise ValueError("Entity type must be a non-empty string.")

        if (
            isinstance(start, bool)
            or not isinstance(start, int)
            or isinstance(end, bool)
            or not isinstance(end, int)
        ):
            raise ValueError("Entity offsets must be integers.")

        if start < 0 or end <= start:
            raise ValueError("Entity offsets are invalid.")

        normalized.add(
            (entity_type.strip().casefold(), start, end)
        )

    return normalized


def _calculate_metrics(true_positive, false_positive, false_negative):
    """Calculate precision, recall and F1 score."""

    precision_denominator = true_positive + false_positive
    recall_denominator = true_positive + false_negative

    precision = (
        true_positive / precision_denominator
        if precision_denominator else 0.0
    )

    recall = (
        true_positive / recall_denominator
        if recall_denominator else 0.0
    )

    f1_score = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0.0
    )

    return {
        "true_positive": true_positive,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "precision": round(precision * 100, 2),
        "recall": round(recall * 100, 2),
        "f1_score": round(f1_score * 100, 2)
    }


def evaluate_detection(expected, predicted):
    """Evaluate predictions for one document."""

    expected_set = _validate_entities(
        expected, "Expected entities"
    )

    predicted_set = _validate_entities(
        predicted, "Predicted entities"
    )

    true_positive = len(expected_set & predicted_set)
    false_positive = len(predicted_set - expected_set)
    false_negative = len(expected_set - predicted_set)

    return _calculate_metrics(
        true_positive,
        false_positive,
        false_negative
    )


def evaluate_dataset(dataset):
    """
    Evaluate detection across multiple labelled documents.

    Expected format:
    [
        {
            "expected": [
                {"type": "CNIC", "start": 0, "end": 13}
            ],
            "predicted": [
                {"type": "CNIC", "start": 0, "end": 13}
            ]
        }
    ]
    """

    if not isinstance(dataset, list):
        raise TypeError("Dataset must be a list.")

    if not dataset:
        raise ValueError("Dataset cannot be empty.")

    totals = {
        "true_positive": 0,
        "false_positive": 0,
        "false_negative": 0
    }

    category_counts = defaultdict(
        lambda: {
            "true_positive": 0,
            "false_positive": 0,
            "false_negative": 0
        }
    )

    successful_documents = 0

    for document in dataset:

        if not isinstance(document, dict):
            raise ValueError("Every document must be a dictionary.")

        expected = _validate_entities(
            document.get("expected"),
            "Expected entities"
        )

        predicted = _validate_entities(
            document.get("predicted"),
            "Predicted entities"
        )

        successful_documents += 1

        matched = expected & predicted
        missed = expected - predicted
        extra = predicted - expected

        for entity_type, _, _ in matched:
            category_counts[entity_type]["true_positive"] += 1

        for entity_type, _, _ in missed:
            category_counts[entity_type]["false_negative"] += 1

        for entity_type, _, _ in extra:
            category_counts[entity_type]["false_positive"] += 1

        totals["true_positive"] += len(matched)
        totals["false_positive"] += len(extra)
        totals["false_negative"] += len(missed)

    micro_metrics = _calculate_metrics(
        totals["true_positive"],
        totals["false_positive"],
        totals["false_negative"]
    )

    category_metrics = {}

    for category, counts in sorted(category_counts.items()):
        category_metrics[category] = _calculate_metrics(
            counts["true_positive"],
            counts["false_positive"],
            counts["false_negative"]
        )

    if category_metrics:
        macro_metrics = {
            metric: round(
                sum(
                    result[metric]
                    for result in category_metrics.values()
                ) / len(category_metrics),
                2
            )
            for metric in ("precision", "recall", "f1_score")
        }
    else:
        macro_metrics = {
            "precision": 0.0,
            "recall": 0.0,
            "f1_score": 0.0
        }

    return {
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "overview": {
            "total_documents": successful_documents,
            "total_expected_entities": (
                totals["true_positive"] +
                totals["false_negative"]
            ),
            "total_predicted_entities": (
                totals["true_positive"] +
                totals["false_positive"]
            )
        },

        "micro_average": micro_metrics,
        "macro_average": macro_metrics,
        "category_metrics": category_metrics,

        "privacy_safe": True,

        "disclaimer": (
            "Metrics measure exact entity type and offset matching "
            "against the supplied labelled dataset. Results depend "
            "on dataset quality and coverage."
        )
    }


def print_accuracy_report(result):
    """Print a readable detection evaluation report."""

    if not isinstance(result, dict):
        raise TypeError("Result must be a dictionary.")

    print("\nSENTINEL AI - DETECTION ACCURACY REPORT")
    print("=" * 55)

    overview = result.get("overview", {})

    print("\nDATASET OVERVIEW")
    print("-" * 55)

    for key, value in overview.items():
        print(f"{key.replace('_', ' ').title()}: {value}")

    print("\nOVERALL MICRO AVERAGE")
    print("-" * 55)

    for key, value in result.get("micro_average", {}).items():
        print(f"{key.replace('_', ' ').title()}: {value}")

    print("\nCATEGORY-WISE RESULTS")
    print("-" * 55)

    for category, metrics in result.get(
        "category_metrics", {}
    ).items():

        print(f"\n{category.upper()}")

        for key, value in metrics.items():
            print(f"  {key.replace('_', ' ').title()}: {value}")

    print("\nMACRO AVERAGE")
    print("-" * 55)

    for key, value in result.get("macro_average", {}).items():
        print(f"{key.replace('_', ' ').title()}: {value}")

    print("\nPrivacy Safe:", result.get("privacy_safe", False))
    print(result.get("disclaimer", ""))
    print("=" * 55)


if __name__ == "__main__":

    sample_dataset = [
        {
            "expected": [
                {"type": "CNIC", "start": 0, "end": 13},
                {"type": "Email", "start": 20, "end": 35}
            ],
            "predicted": [
                {"type": "CNIC", "start": 0, "end": 13},
                {"type": "Email", "start": 20, "end": 35}
            ]
        },
        {
            "expected": [
                {"type": "Phone Number", "start": 5, "end": 17}
            ],
            "predicted": [
                {"type": "Phone Number", "start": 5, "end": 17},
                {"type": "CNIC", "start": 25, "end": 38}
            ]
        }
    ]

    report = evaluate_dataset(sample_dataset)
    print_accuracy_report(report)
