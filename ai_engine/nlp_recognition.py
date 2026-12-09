
"""
SENTINEL AI - Advanced NLP Entity Recognition

Features:
1. Named entity recognition using spaCy.
2. Person, organization and location detection.
3. Email, phone and CNIC recognition.
4. Entity positions and confidence.
5. Duplicate entity removal.
6. Safe entity reporting.
"""

import re


ENTITY_PATTERNS = {
    "Email": re.compile(
        r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+(?![\w.-])"
    ),
    "Phone Number": re.compile(
        r"(?<!\d)(?:(?:\+92|0092|0)[\s-]?)?3\d{2}[\s-]?\d{7}(?!\d)"
    ),
    "CNIC": re.compile(
        r"(?<!\d)\d{5}-\d{7}-\d(?!\d)"
    )
}


def get_position(text, start, end):
    """Return line and column information."""

    line = text.count("\n", 0, start) + 1
    previous_newline = text.rfind("\n", 0, start)

    column = start + 1 if previous_newline == -1 else start - previous_newline

    return {
        "start": start,
        "end": end,
        "line": line,
        "column": column
    }


def detect_pattern_entities(text):
    """Detect common sensitive entities with regular expressions."""

    results = []

    for entity_type, pattern in ENTITY_PATTERNS.items():

        for match in pattern.finditer(text):

            results.append({
                "text": match.group(),
                "type": entity_type,
                "start": match.start(),
                "end": match.end(),
                "confidence": 0.98,
                "source": "pattern"
            })

    return results


def detect_spacy_entities(text, model_name="en_core_web_sm"):
    """
    Detect names, organizations and locations with spaCy.

    Returns an empty list if spaCy or its model is unavailable.
    """

    try:
        import spacy

        try:
            nlp = spacy.load(model_name)
        except OSError:
            return []

        doc = nlp(text)

        entity_mapping = {
            "PERSON": "Person",
            "ORG": "Organization",
            "GPE": "Location",
            "LOC": "Location",
            "FAC": "Location",
            "DATE": "Date",
            "MONEY": "Financial Information"
        }

        results = []

        for entity in doc.ents:

            entity_type = entity_mapping.get(entity.label_)

            if not entity_type:
                continue

            results.append({
                "text": entity.text,
                "type": entity_type,
                "start": entity.start_char,
                "end": entity.end_char,
                "confidence": 0.85,
                "source": "spacy"
            })

        return results

    except ImportError:
        return []


def remove_duplicate_entities(entities):
    """Remove exact duplicate entities while preserving positions."""

    unique = []
    seen = set()

    for entity in entities:

        key = (
            entity["type"],
            entity["start"],
            entity["end"]
        )

        if key in seen:
            continue

        seen.add(key)
        unique.append(entity)

    return sorted(
        unique,
        key=lambda item: (item["start"], item["end"])
    )


def recognize_entities(text, use_spacy=True):
    """
    Main NLP recognition function.

    Pattern detection always runs.
    spaCy detection is optional.
    """

    if not isinstance(text, str):
        raise TypeError("Input text must be a string.")

    if not text.strip():
        return {
            "total_entities": 0,
            "entities": [],
            "entities_by_type": {},
            "spacy_available": False
        }

    entities = detect_pattern_entities(text)

    spacy_entities = []

    if use_spacy:
        spacy_entities = detect_spacy_entities(text)

    entities.extend(spacy_entities)
    entities = remove_duplicate_entities(entities)

    for entity in entities:

        position = get_position(
            text,
            entity["start"],
            entity["end"]
        )

        entity.update(position)

    counts = {}

    for entity in entities:
        entity_type = entity["type"]
        counts[entity_type] = counts.get(entity_type, 0) + 1

    return {
        "total_entities": len(entities),
        "entities": entities,
        "entities_by_type": counts,
        "spacy_available": bool(spacy_entities)
    }


def generate_entity_summary(report):
    """Create a readable summary without changing entity data."""

    lines = [
        "SENTINEL AI - NLP ENTITY REPORT",
        "=" * 40,
        f"Total Entities: {report['total_entities']}",
        "",
        "Entities by Type:"
    ]

    for entity_type, count in report["entities_by_type"].items():
        lines.append(f"- {entity_type}: {count}")

    lines.append("")
    lines.append("Detected Entities:")

    for entity in report["entities"]:
        lines.append(
            f"- {entity['type']} | "
            f"Line {entity['line']} | "
            f"Column {entity['column']} | "
            f"Confidence: {entity['confidence']}"
        )

    return "\n".join(lines)


if __name__ == "__main__":

    sample_text = """
    Employee: Ahmed Khan
    Organization: ABC Technologies
    Location: Lahore
    CNIC: 35202-1234567-1
    Email: ahmed@example.com
    Phone: 03001234567
    """

    report = recognize_entities(sample_text)

    print(generate_entity_summary(report))
