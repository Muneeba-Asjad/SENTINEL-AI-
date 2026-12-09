
"""
SENTINEL AI - Security Configuration Test Suite

Tests configuration, file validation,
text validation and privacy settings.
"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ai_engine.security_config import (
    SECURITY_CONFIG,
    validate_security_config,
    validate_file,
    validate_text_input,
    get_security_configuration
)


class TestSecurityConfig(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_dir = Path(self.temp_dir.name)
        self.config = SECURITY_CONFIG.copy()

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_file(self, name="sample.txt", content=b"Test document"):
        path = self.test_dir / name
        path.write_bytes(content)
        return path

    # CONFIGURATION TESTS

    def test_default_configuration(self):
        result = validate_security_config()
        self.assertTrue(result["valid"])

    def test_custom_valid_configuration(self):
        result = validate_security_config(self.config)
        self.assertTrue(result["valid"])

    def test_invalid_configuration_type(self):
        result = validate_security_config("invalid")
        self.assertFalse(result["valid"])

    def test_missing_configuration(self):
        config = self.config.copy()
        del config["MAX_FILE_SIZE_MB"]

        result = validate_security_config(config)

        self.assertFalse(result["valid"])
        self.assertIn(
            "Missing configuration: MAX_FILE_SIZE_MB",
            result["errors"]
        )

    def test_multiple_missing_keys(self):
        config = self.config.copy()
        del config["MAX_FILE_SIZE_MB"]
        del config["REPORT_DIRECTORY"]

        result = validate_security_config(config)
        self.assertEqual(len(result["errors"]), 2)

    def test_zero_file_size(self):
        config = self.config.copy()
        config["MAX_FILE_SIZE_MB"] = 0

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_negative_file_size(self):
        config = self.config.copy()
        config["MAX_FILE_SIZE_MB"] = -1

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_float_file_size(self):
        config = self.config.copy()
        config["MAX_FILE_SIZE_MB"] = 2.5

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_string_file_size(self):
        config = self.config.copy()
        config["MAX_FILE_SIZE_MB"] = "25"

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_invalid_text_length(self):
        config = self.config.copy()
        config["MAX_TEXT_LENGTH"] = 0

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_invalid_password_length(self):
        config = self.config.copy()
        config["MIN_PASSWORD_LENGTH"] = 7

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_minimum_password_length(self):
        config = self.config.copy()
        config["MIN_PASSWORD_LENGTH"] = 8

        self.assertTrue(
            validate_security_config(config)["valid"]
        )

    # EXTENSION TESTS

    def test_empty_extensions(self):
        config = self.config.copy()
        config["ALLOWED_EXTENSIONS"] = []

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_extensions_wrong_type(self):
        config = self.config.copy()
        config["ALLOWED_EXTENSIONS"] = ".pdf"

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_extension_without_dot(self):
        config = self.config.copy()
        config["ALLOWED_EXTENSIONS"] = ["pdf"]

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_extension_with_slash(self):
        config = self.config.copy()
        config["ALLOWED_EXTENSIONS"] = [".pdf/test"]

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_extension_with_backslash(self):
        config = self.config.copy()
        config["ALLOWED_EXTENSIONS"] = [".pdf\\test"]

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_non_string_extension(self):
        config = self.config.copy()
        config["ALLOWED_EXTENSIONS"] = [123]

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_valid_extensions(self):
        config = self.config.copy()
        config["ALLOWED_EXTENSIONS"] = [
            ".pdf", ".docx", ".txt"
        ]

        self.assertTrue(
            validate_security_config(config)["valid"]
        )

    # SECURITY AND PRIVACY TESTS

    def test_invalid_masking_type(self):
        config = self.config.copy()
        config["MASK_SENSITIVE_DATA"] = "True"

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_invalid_privacy_setting(self):
        config = self.config.copy()
        config["REMOVE_RAW_VALUES_FROM_REPORTS"] = 1

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_invalid_audit_setting(self):
        config = self.config.copy()
        config["ENABLE_AUDIT_LOGGING"] = "yes"

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_masking_warning(self):
        config = self.config.copy()
        config["MASK_SENSITIVE_DATA"] = False

        result = validate_security_config(config)

        self.assertIn(
            "Sensitive data masking is disabled.",
            result["warnings"]
        )

    def test_raw_values_warning(self):
        config = self.config.copy()
        config["REMOVE_RAW_VALUES_FROM_REPORTS"] = False

        result = validate_security_config(config)

        self.assertIn(
            "Reports may expose sensitive information.",
            result["warnings"]
        )

    def test_both_privacy_warnings(self):
        config = self.config.copy()
        config["MASK_SENSITIVE_DATA"] = False
        config["REMOVE_RAW_VALUES_FROM_REPORTS"] = False

        result = validate_security_config(config)

        self.assertEqual(len(result["warnings"]), 2)

    # REPORT DIRECTORY TESTS

    def test_empty_report_directory(self):
        config = self.config.copy()
        config["REPORT_DIRECTORY"] = ""

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_whitespace_report_directory(self):
        config = self.config.copy()
        config["REPORT_DIRECTORY"] = "   "

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    def test_invalid_report_directory_type(self):
        config = self.config.copy()
        config["REPORT_DIRECTORY"] = 123

        self.assertFalse(
            validate_security_config(config)["valid"]
        )

    # FILE VALIDATION TESTS

    def test_valid_txt_file(self):
        path = self.create_file()

        result = validate_file(path)

        self.assertTrue(result["valid"])
        self.assertEqual(result["extension"], ".txt")

    def test_valid_pdf_file(self):
        path = self.create_file("sample.pdf")

        self.assertTrue(validate_file(path)["valid"])

    def test_valid_docx_file(self):
        path = self.create_file("sample.docx")

        self.assertTrue(validate_file(path)["valid"])

    def test_string_file_path(self):
        path = self.create_file()

        self.assertTrue(validate_file(str(path))["valid"])

    def test_missing_file(self):
        path = self.test_dir / "missing.txt"

        result = validate_file(path)

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "File does not exist."
        )

    def test_directory_rejected(self):
        path = self.test_dir / "folder"
        path.mkdir()

        self.assertFalse(validate_file(path)["valid"])

    def test_unsupported_extension(self):
        path = self.create_file("sample.exe")

        result = validate_file(path)

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "File type is not allowed."
        )

    def test_uppercase_extension(self):
        path = self.create_file("sample.TXT")

        self.assertTrue(validate_file(path)["valid"])

    def test_empty_file_is_valid_for_basic_file_validation(self):
        # validate_file checks extension, existence and size.
        # Empty-file rejection is handled by upload_security.py.
        path = self.create_file(content=b"")

        self.assertTrue(validate_file(path)["valid"])

    def test_file_size_limit(self):
        path = self.create_file(content=b"123456")

        with patch.dict(
            SECURITY_CONFIG,
            {"MAX_FILE_SIZE_MB": 0}
        ):
            result = validate_file(path)

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "File exceeds maximum size."
        )

    def test_file_within_size_limit(self):
        path = self.create_file(content=b"123456")

        with patch.dict(
            SECURITY_CONFIG,
            {"MAX_FILE_SIZE_MB": 1}
        ):
            result = validate_file(path)

        self.assertTrue(result["valid"])

    def test_file_size_information(self):
        path = self.create_file()

        result = validate_file(path)

        self.assertIn("file_size_mb", result)
        self.assertIn("extension", result)

    def test_invalid_file_path_type(self):
        result = validate_file(None)

        self.assertFalse(result["valid"])

    def test_empty_file_path(self):
        result = validate_file("")

        self.assertFalse(result["valid"])

    # TEXT VALIDATION TESTS

    def test_valid_text(self):
        result = validate_text_input("SENTINEL AI test")

        self.assertTrue(result["valid"])

    def test_empty_text(self):
        result = validate_text_input("")

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "Document text is empty."
        )

    def test_whitespace_text(self):
        self.assertFalse(
            validate_text_input("   ")["valid"]
        )

    def test_non_string_text(self):
        result = validate_text_input(123)

        self.assertFalse(result["valid"])

    def test_none_text(self):
        self.assertFalse(
            validate_text_input(None)["valid"]
        )

    def test_text_at_maximum_length(self):
        text = "A" * 100

        with patch.dict(
            SECURITY_CONFIG,
            {"MAX_TEXT_LENGTH": 100}
        ):
            result = validate_text_input(text)

        self.assertTrue(result["valid"])
        self.assertEqual(result["character_count"], 100)

    def test_text_exceeds_maximum_length(self):
        text = "A" * 101

        with patch.dict(
            SECURITY_CONFIG,
            {"MAX_TEXT_LENGTH": 100}
        ):
            result = validate_text_input(text)

        self.assertFalse(result["valid"])

    # CONFIGURATION SUMMARY TESTS

    def test_configuration_summary(self):
        result = get_security_configuration()

        self.assertTrue(result["configuration_valid"])
        self.assertIn("maximum_file_size_mb", result)
        self.assertIn("allowed_extensions", result)
        self.assertIn("maximum_text_length", result)
        self.assertIn("masking_enabled", result)
        self.assertIn("privacy_safe_reports", result)
        self.assertIn("audit_logging_enabled", result)

    def test_default_summary_values(self):
        result = get_security_configuration()

        self.assertEqual(result["maximum_file_size_mb"], 25)
        self.assertEqual(
            result["allowed_extensions"],
            [".pdf", ".docx", ".txt"]
        )
        self.assertTrue(result["masking_enabled"])
        self.assertTrue(result["privacy_safe_reports"])
        self.assertTrue(result["audit_logging_enabled"])

    def test_summary_has_no_validation_errors(self):
        result = get_security_configuration()

        self.assertEqual(result["validation_errors"], [])

    def test_summary_warnings_are_list(self):
        result = get_security_configuration()

        self.assertIsInstance(result["warnings"], list)


if __name__ == "__main__":
    unittest.main(verbosity=2)
