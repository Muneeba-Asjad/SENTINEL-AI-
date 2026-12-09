
"""
SENTINEL AI - Classifier Accuracy Integration

Connects the existing classifier.py with accuracy_evaluator.py.
Uses exact entity type and character-offset matching.
"""

from ai_engine.classifier import classify_text
from ai_engine.accuracy_evaluator import evaluate_dataset


def evaluate_classifier_dataset(dataset):
    """
    Evaluate the real SENTINEL AI classifier.

    Dataset format:
    [
        {
            "text": "CNIC: 35202-1234567-1",
            "expected": [
                {"type": "CNIC", "start": 6, "end": 19}
            ]
        }
    ]

    Expected labels must be manually verified.
    """

    if not isinstance(dataset, list):
        raise TypeError("Dataset must be a list.")

    if not dataset:
        raise ValueError("Dataset cannot be empty.")

    evaluation_records = []

    for index, document in enumerate(dataset):

        if not isinstance(document, dict):
            raise ValueError(
                f"Document {index + 1} must be a dictionary."
            )

        text = document.get("text")
        expected = document.get("expected")

        if not isinstance(text, str):
            raise ValueError(
                f"Document {index + 1} must contain text."
            )

        if not isinstance(expected, list):
            raise ValueError(
                f"Document {index + 1} must contain an expected list."
            )

        # Run the actual SENTINEL AI classifier.
        findings = classify_text(text)

        # Keep only the fields needed for evaluation.
        predicted = [
            {
                "type": finding["type"],
                "start": finding["start"],
                "end": finding["end"]
            }
            for finding in findings
        ]

        evaluation_records.append({
            "expected": expected,
            "predicted": predicted
        })

    result = evaluate_dataset(evaluation_records)

    result["classifier"] = "SENTINEL AI classify_text"
    result["evaluation_method"] = "Exact type and offset matching"
    result["privacy_safe"] = True

    return result


def print_classifier_accuracy_report(result):
    """Display the classifier's accuracy evaluation."""

    if not isinstance(result, dict):
        raise TypeError("Result must be a dictionary.")

    print("\nSENTINEL AI - REAL CLASSIFIER EVALUATION")
    print("=" * 55)

    print("Classifier:", result.get("classifier", "Unknown"))
    print("Method:", result.get("evaluation_method", "Unknown"))

    overview = result.get("overview", {})

    print("\nDATASET OVERVIEW")
    print("-" * 55)

    for key, value in overview.items():
        print(f"{key.replace('_', ' ').title()}: {value}")

    print("\nOVERALL MICRO METRICS")
    print("-" * 55)

    for key, value in result.get("micro_average", {}).items():
        print(f"{key.replace('_', ' ').title()}: {value}%")

    print("\nCATEGORY-WISE METRICS")
    print("-" * 55)

    for category, metrics in result.get(
        "category_metrics", {}
    ).items():

        print(f"\n{category}")

        for key, value in metrics.items():
            print(f"  {key.replace('_', ' ').title()}: {value}%")

    print("\nMACRO AVERAGE")
    print("-" * 55)

    for key, value in result.get("macro_average", {}).items():
        print(f"{key.replace('_', ' ').title()}: {value}%")

    print("\nPrivacy Safe:", result.get("privacy_safe", False))
    print("=" * 55)


if __name__ == "__main__":

    sample_text = (
        "CNIC: 35202-1234567-1\n"
        "Email: test.user@gmail.com"
    )

    sample_dataset = [
        {
            "text": sample_text,
            "expected": [
                {
                    "type": "CNIC",
                    "start": sample_text.index("35202-1234567-1"),
                    "end": sample_text.index("35202-1234567-1")
                    + len("35202-1234567-1")
                },
                {
                    "type": "Email",
                    "start": sample_text.index("test.user@gmail.com"),
                    "end": sample_text.index("test.user@gmail.com")
                    + len("test.user@gmail.com")
                }
            ]
        }
    ]

    report = evaluate_classifier_dataset(sample_dataset)
    print_classifier_accuracy_report(report)
