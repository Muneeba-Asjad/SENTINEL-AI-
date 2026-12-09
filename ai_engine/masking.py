
"""
SENTINEL AI - Smart Sensitive Data Masking Engine

Features:
1. Type-specific masking
2. Full masking
3. Partial masking
4. Overlapping finding protection
5. Safe masking audit logs
6. Automatic detection integration
"""

from collections import Counter


MASKABLE_TYPES = {
    "CNIC",
    "Email",
    "Phone Number",
    "Credit Card",
    "Bank Account",
    "Password",
    "API Key",
    "IPv4 Address",
    "Date of Birth",
    "Confidential Data"
}


def mask_characters(value, mask_char="*"):
    """Mask letters and digits while preserving punctuation."""
    return "".join(
        mask_char if char.isalnum() else char
        for char in value
    )


def mask_last_digits(value, keep=4, mask_char="*"):
    """Hide all but the last few alphanumeric characters."""
    positions = [
        index for index, char in enumerate(value)
        if char.isalnum()
    ]

    hidden_positions = positions[:-keep] if keep else positions

    result = list(value)

    for index in hidden_positions:
        result[index] = mask_char

    return "".join(result)


def mask_email(value, mask_char="*"):
    """Keep the first local-part character and domain visible."""
    if "@" not in value:
        return mask_char * len(value)

    local, domain = value.rsplit("@", 1)

    if not local:
        return mask_char * len(value)

    if len(local) == 1:
        masked_local = mask_char
    else:
        masked_local = local[0] + mask_char * (len(local) - 1)

    return masked_local + "@" + domain


def mask_ip_address(value, mask_char="*"):
    """Mask the final IPv4 octet."""
    parts = value.split(".")

    if len(parts) != 4:
        return mask_char * len(value)

    return ".".join(parts[:3] + [mask_char * len(parts[3])])


def apply_mask(value, finding_type, strategy="type_specific",
               mask_char="*"):
    """Apply the requested masking strategy."""

    if not isinstance(value, str):
        value = str(value)

    if strategy == "full":
        return mask_characters(value, mask_char)

    if strategy == "partial":
        return mask_last_digits(value, keep=4, mask_char=mask_char)

    if strategy != "type_specific":
        raise ValueError(
            "Invalid strategy. Use full, partial or type_specific."
        )

    if finding_type in ("Password", "API Key", "Confidential Data"):
        return mask_characters(value, mask_char)

    if finding_type == "Email":
        return mask_email(value, mask_char)

    if finding_type == "IPv4 Address":
        return mask_ip_address(value, mask_char)

    if finding_type in (
        "CNIC",
        "Phone Number",
        "Credit Card",
        "Bank Account"
    ):
        return mask_last_digits(value, keep=4, mask_char=mask_char)

    if finding_type == "Date of Birth":
        return mask_characters(value, mask_char)

    return mask_characters(value, mask_char)


def get_valid_findings(text, findings):
    """
    Validate finding positions and remove overlapping findings.
    The original text is never modified during validation.
    """

    valid = []

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        finding_type = finding.get("type", "Unknown")

        if finding_type not in MASKABLE_TYPES:
            continue

        start = finding.get("start")
        end = finding.get("end")
        value = finding.get("value")

        if not isinstance(start, int) or not isinstance(end, int):
            continue

        if start < 0 or end > len(text) or start >= end:
            continue

        actual_value = text[start:end]

        # Prevent masking incorrect text due to stale offsets.
        if value is not None and actual_value != str(value):
            continue

        valid.append({
            "type": finding_type,
            "start": start,
            "end": end,
            "value": actual_value
        })

    # Prefer longer findings when positions overlap.
    valid.sort(
        key=lambda item: (
            item["start"],
            -(item["end"] - item["start"])
        )
    )

    selected = []
    last_end = -1

    for finding in valid:
        if finding["start"] < last_end:
            continue

        selected.append(finding)
        last_end = finding["end"]

    return selected


def mask_document(text, findings, strategy="type_specific",
                  mask_char="*"):
    """
    Mask sensitive findings and return a safe audit summary.

    Returns:
        masked_text
        total_masked
        masked_by_type
        masking_log
        strategy
    """

    if not isinstance(text, str):
        raise TypeError("Document text must be a string.")

    if not isinstance(findings, (list, tuple)):
        raise TypeError("Findings must be a list or tuple.")

    if not isinstance(mask_char, str) or len(mask_char) != 1:
        raise ValueError("mask_char must be exactly one character.")

    if strategy not in ("full", "partial", "type_specific"):
        raise ValueError(
            "Strategy must be full, partial or type_specific."
        )

    valid_findings = get_valid_findings(text, findings)

    masked_text = text
    masking_log = []
    type_counter = Counter()

    # Replace from right to left to preserve original offsets.
    for finding in reversed(valid_findings):
        start = finding["start"]
        end = finding["end"]
        original_value = finding["value"]
        finding_type = finding["type"]

        masked_value = apply_mask(
            original_value,
            finding_type,
            strategy,
            mask_char
        )

        masked_text = (
            masked_text[:start]
            + masked_value
            + masked_text[end:]
        )

        type_counter[finding_type] += 1

        # Never store the original sensitive value in the log.
        masking_log.append({
            "type": finding_type,
            "start": start,
            "end": end,
            "masked_value": masked_value,
            "status": "masked"
        })

    masking_log.reverse()

    return {
        "masked_text": masked_text,
        "total_masked": len(valid_findings),
        "masked_by_type": dict(type_counter),
        "masking_log": masking_log,
        "strategy": strategy
    }


def mask_sensitive_data(text, findings, strategy="type_specific"):
    """Simple helper that returns only the masked text."""
    result = mask_document(text, findings, strategy)
    return result["masked_text"]


def mask_text_automatically(text, strategy="type_specific"):
    """Detect sensitive data first, then mask it automatically."""

    from ai_engine.classifier import classify_text

    findings = classify_text(text)

    return mask_document(
        text,
        findings,
        strategy=strategy
    )


if __name__ == "__main__":

    sample_text = (
        "CNIC: 35202-1234567-1\n"
        "Email: test@gmail.com\n"
        "Phone: 03001234567\n"
        "Password: MySecret123\n"
        "Card: 4532015112830366"
    )

    from ai_engine.classifier import classify_text

    detected_findings = classify_text(sample_text)

    result = mask_document(
        sample_text,
        detected_findings,
        strategy="type_specific"
    )

    print("\nSENTINEL AI - SMART MASKING ENGINE")
    print("=" * 45)

    print("\nOriginal Document:")
    print(sample_text)

    print("\nMasked Document:")
    print(result["masked_text"])

    print("\nTotal Masked:", result["total_masked"])
    print("Masked by Type:", result["masked_by_type"])
    print("Strategy:", result["strategy"])
