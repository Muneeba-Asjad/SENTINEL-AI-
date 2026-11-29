
"""
SENTINEL AI - Advanced Duplicate Sensitive Data Detection

Features:
1. Detect repeated sensitive values.
2. Count duplicate occurrences.
3. Track line and column locations.
4. Group duplicates by sensitive data type.
5. Generate privacy-safe duplicate reports.
"""


from collections import defaultdict


def find_occurrences(text, value):
    """Find all exact occurrences of a value in text."""

    positions = []
    start = 0

    while True:
        index = text.find(value, start)

        if index == -1:
            break

        positions.append(index)
        start = index + 1

    return positions


def get_line_column(text, position):
    """Convert character position into line and column numbers."""

    line = text.count("\n", 0, position) + 1
    last_newline = text.rfind("\n", 0, position)

    column = position + 1 if last_newline == -1 else position - last_newline

    return {
        "line": line,
        "column": column
    }


def detect_duplicate_sensitive_data(text, findings):
    """
    Detect duplicate sensitive values using classifier findings.

    Original sensitive values are not included in the output.
    """

    if not isinstance(text, str):
        raise TypeError("Text must be a string.")

    if not isinstance(findings, (list, tuple)):
        raise TypeError("Findings must be a list or tuple.")

    grouped = defaultdict(list)

    for finding in findings:

        if not isinstance(finding, dict):
            continue

        value = finding.get("value")
        finding_type = finding.get("type", "Unknown")

        if not isinstance(value, str) or not value:
            continue

        start = finding.get("start")
        end = finding.get("end")

        # Validate original classifier offsets.
        if not isinstance(start, int) or not isinstance(end, int):
            continue

        if start < 0 or end > len(text) or start >= end:
            continue

        if text[start:end] != value:
            continue

        grouped[(finding_type, value)].append(start)

    duplicate_results = []
    category_counter = defaultdict(int)

    for (finding_type, value), positions in grouped.items():

        # A duplicate requires at least two occurrences.
        if len(positions) < 2:
            continue

        locations = []

        for position in sorted(positions):
            location = get_line_column(text, position)

            locations.append({
                "line": location["line"],
                "column": location["column"],
                "position": position
            })

        duplicate_count = len(positions) - 1
        category_counter[finding_type] += 1

        duplicate_results.append({
            "type": finding_type,
            "occurrences": len(positions),
            "duplicate_count": duplicate_count,
            "locations": locations,
            "risk_note": (
                "Repeated sensitive information increases "
                "the potential exposure risk."
            )
        })

    duplicate_results.sort(
        key=lambda item: item["occurrences"],
        reverse=True
    )

    return {
        "total_duplicate_groups": len(duplicate_results),
        "total_duplicate_occurrences": sum(
            item["duplicate_count"] for item in duplicate_results
        ),
        "duplicate_groups": duplicate_results,
        "duplicates_by_type": dict(category_counter)
    }


def generate_duplicate_summary(duplicate_report):
    """Generate a readable summary without exposing sensitive values."""

    groups = duplicate_report.get("duplicate_groups", [])

    if not groups:
        return "No duplicate sensitive data detected."

    lines = [
        "SENTINEL AI - DUPLICATE DETECTION REPORT",
        "=" * 45,
        f"Duplicate Groups: {len(groups)}",
        (
            "Repeated Occurrences: "
            f"{duplicate_report.get('total_duplicate_occurrences', 0)}"
        ),
        "",
        "Duplicate Details:"
    ]

    for index, item in enumerate(groups, start=1):

        locations = ", ".join(
            f"Line {location['line']}"
            for location in item["locations"]
        )

        lines.append(
            f"{index}. Type: {item['type']} | "
            f"Occurrences: {item['occurrences']} | "
            f"Locations: {locations}"
        )

    return "\n".join(lines)


if __name__ == "__main__":

    from ai_engine.classifier import classify_text

    sample_text = (
        "CNIC: 35202-1234567-1\n"
        "Email: test@gmail.com\n"
        "Another CNIC: 35202-1234567-1\n"
        "Another Email: test@gmail.com\n"
        "Phone: 03001234567"
    )

    findings = classify_text(sample_text)

    report = detect_duplicate_sensitive_data(
        sample_text,
        findings
    )

    print(generate_duplicate_summary(report))
