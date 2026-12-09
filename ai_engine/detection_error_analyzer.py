
"""
SENTINEL AI - Detection Error Analyzer

Identifies false positives and false negatives
using the real SENTINEL AI classifier.

Raw document text and sensitive values are never
included in the returned error report.
"""

from collections import Counter
from ai_engine.classifier import classify_text


def normalize_type(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Entity type must be a non-empty string.")
    return value.strip().casefold()


def validate_entity(entity, field_name):
    if not isinstance(entity, dict):
        raise ValueError(f"{field_name} entity must be a dictionary.")

    entity_type = entity.get("type", entity.get("category"))
    start = entity.get("start")
    end = entity.get("end")

    normalized_type = normalize_type(entity_type)

    if (
        isinstance(start, bool)
        or not isinstance(start, int)
        or isinstance(end, bool)
        or not isinstance(end, int)
        or start < 0
        or end <= start
    ):
        raise ValueError(f"Invalid offsets in {field_name} entity.")

    return normalized_type, start, end


def validate_dataset(dataset):
    if not isinstance(dataset, list):
        raise ValueError("Dataset must be a list.")

    for index, item in enumerate(dataset):
        if not isinstance(item, dict):
            raise ValueError(f"Document {index} must be a dictionary.")

        text = item.get("text")
        expected = item.get("expected")

        if not isinstance(text, str) or not text.strip():
            raise ValueError(f"Document {index} has invalid text.")

        if not isinstance(expected, list):
            raise ValueError(
                f"Document {index} expected entities must be a list."
            )

        for entity in expected:
            entity_type, start, end = validate_entity(
                entity, "Expected"
            )
            if end > len(text):
                raise ValueError(
                    f"Expected entity offset exceeds document {index}."
                )


def analyze_detection_errors(dataset):
    """
    Compare expected entities with real classifier predictions.

    Matching rule:
    Exact entity type + start offset + end offset.
    """
    validate_dataset(dataset)

    false_positives = []
    false_negatives = []
    document_results = []

    category_errors = Counter()

    total_expected = 0
    total_predicted = 0

    for document_index, document in enumerate(dataset):
        text = document["text"]

        expected_entities = [
            validate_entity(entity, "Expected")
            for entity in document["expected"]
        ]

        predicted_raw = classify_text(text)

        if not isinstance(predicted_raw, list):
            raise ValueError(
                f"Classifier returned invalid output for document {document_index}."
            )

        predicted_entities = []

        for entity in predicted_raw:
            normalized = validate_entity(entity, "Predicted")

            if normalized[2] > len(text):
                raise ValueError(
                    f"Predicted entity offset exceeds document {document_index}."
                )

            predicted_entities.append(normalized)

        expected_counts = Counter(expected_entities)
        predicted_counts = Counter(predicted_entities)

        total_expected += len(expected_entities)
        total_predicted += len(predicted_entities)

        document_fp = 0
        document_fn = 0

        for entity, count in (predicted_counts - expected_counts).items():
            entity_type, start, end = entity

            for _ in range(count):
                false_positives.append({
                    "document_index": document_index,
                    "entity_type": entity_type,
                    "start": start,
                    "end": end,
                    "error": "False Positive",
                })

            document_fp += count
            category_errors[entity_type] += count

        for entity, count in (expected_counts - predicted_counts).items():
            entity_type, start, end = entity

            for _ in range(count):
                false_negatives.append({
                    "document_index": document_index,
                    "entity_type": entity_type,
                    "start": start,
                    "end": end,
                    "error": "False Negative",
                })

            document_fn += count
            category_errors[entity_type] += count

        document_results.append({
            "document_index": document_index,
            "expected_count": len(expected_entities),
            "predicted_count": len(predicted_entities),
            "false_positive_count": document_fp,
            "false_negative_count": document_fn,
            "status": (
                "Correct"
                if document_fp == 0 and document_fn == 0
                else "Errors Found"
            ),
        })

    return {
        "total_documents": len(dataset),
        "total_expected": total_expected,
        "total_predicted": total_predicted,
        "false_positive_count": len(false_positives),
        "false_negative_count": len(false_negatives),
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "category_errors": dict(category_errors),
        "document_results": document_results,
        "privacy_safe": True,
        "matching_method": "Exact entity type and offset matching",
        "disclaimer": (
            "Error analysis depends on the correctness of the supplied "
            "expected labels and test dataset."
        ),
    }


def print_error_report(result):
    if not isinstance(result, dict):
        raise ValueError("Result must be a dictionary.")

    print("\nSENTINEL AI - DETECTION ERROR ANALYSIS")
    print("=" * 55)

    print(f"Documents: {result.get('total_documents', 0)}")
    print(f"Expected Entities: {result.get('total_expected', 0)}")
    print(f"Predicted Entities: {result.get('total_predicted', 0)}")

    print("\nERROR SUMMARY")
    print("-" * 55)
    print(f"False Positives: {result.get('false_positive_count', 0)}")
    print(f"False Negatives: {result.get('false_negative_count', 0)}")

    print("\nCATEGORY ERRORS")
    print("-" * 55)

    for category, count in result.get("category_errors", {}).items():
        print(f"{category}: {count}")

    print("\nDOCUMENT RESULTS")
    print("-" * 55)

    for item in result.get("document_results", []):
        print(
            f"Document {item['document_index']}: {item['status']} | "
            f"FP: {item['false_positive_count']} | "
            f"FN: {item['false_negative_count']}"
        )

    print(f"\nPrivacy Safe: {result.get('privacy_safe', False)}")
    print(result.get("disclaimer", ""))
    print("=" * 55)


if __name__ == "__main__":
    sample_text = (
        "My CNIC is 35202-1234567-1 "
        "and email is test.user@gmail.com"
    )

    sample_dataset = [
        {
            "text": sample_text,
            "expected": [
                {
                    "type": "CNIC",
                    "start": sample_text.index("35202"),
                    "end": sample_text.index("35202") + len(
                        "35202-1234567-1"
                    ),
                },
                {
                    "type": "Email",
                    "start": sample_text.index("test.user"),
                    "end": sample_text.index("test.user") + len(
                        "test.user@gmail.com"
                    ),
                },
            ],
        }
    ]

    report = analyze_detection_errors(sample_dataset)
    print_error_report(report)
