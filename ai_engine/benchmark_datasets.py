
"""
SENTINEL AI - Labeled Benchmark Datasets

Provides sample labeled datasets for evaluating
the actual SENTINEL AI classifier.
"""


def make_entity(text, value, entity_type):
    """Create an expected entity with exact character positions."""
    start = text.index(value)

    return {
        "type": entity_type,
        "start": start,
        "end": start + len(value)
    }


def make_case(text, entities=None):
    """Create one labeled document."""
    return {
        "text": text,
        "expected": entities or []
    }


def build_benchmark_suites():
    """Build separate benchmark suites for supported PII types."""

    # CNIC test cases
    cnic_text_1 = "Employee CNIC: 35202-1234567-1"
    cnic_text_2 = "Identity number: 37405-7654321-9"

    cnic_dataset = [
        make_case(
            cnic_text_1,
            [make_entity(cnic_text_1, "35202-1234567-1", "CNIC")]
        ),
        make_case(
            cnic_text_2,
            [make_entity(cnic_text_2, "37405-7654321-9", "CNIC")]
        ),
        make_case("No identity information is present here.")
    ]

    # Email test cases
    email_text_1 = "Contact: test.user@gmail.com"
    email_text_2 = "Official email: security.team@example.com"

    email_dataset = [
        make_case(
            email_text_1,
            [make_entity(email_text_1, "test.user@gmail.com", "Email")]
        ),
        make_case(
            email_text_2,
            [make_entity(email_text_2, "security.team@example.com", "Email")]
        ),
        make_case("This document contains no email address.")
    ]

    # Phone number test cases
    phone_text_1 = "Mobile: 03001234567"
    phone_text_2 = "Contact number: 03123456789"

    phone_dataset = [
        make_case(
            phone_text_1,
            [make_entity(phone_text_1, "03001234567", "Phone Number")]
        ),
        make_case(
            phone_text_2,
            [make_entity(phone_text_2, "03123456789", "Phone Number")]
        ),
        make_case("No contact number is available.")
    ]

    # Password test cases
    password_text_1 = "Password: SecurePass@123"
    password_text_2 = "User password: MySecret#456"

    password_dataset = [
        make_case(
            password_text_1,
            [make_entity(password_text_1, "SecurePass@123", "Password")]
        ),
        make_case(
            password_text_2,
            [make_entity(password_text_2, "MySecret#456", "Password")]
        ),
        make_case("No credentials are included in this document.")
    ]

    return [
        {"name": "CNIC Dataset", "dataset": cnic_dataset},
        {"name": "Email Dataset", "dataset": email_dataset},
        {"name": "Phone Dataset", "dataset": phone_dataset},
        {"name": "Password Dataset", "dataset": password_dataset}
    ]
