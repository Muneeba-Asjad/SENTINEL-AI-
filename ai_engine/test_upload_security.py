
"""
SENTINEL AI - Upload Security Tests

Comprehensive tests for secure document upload validation.
"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ai_engine.upload_security import validate_uploaded_file
from ai_engine.security_config import SECURITY_CONFIG


class TestUploadSecurity(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_dir = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_file(self, name="sample.txt", content=b"Test document"):
        file_path = self.test_dir / name
        file_path.write_bytes(content)
        return file_path

    # --------------------------------------------------
    # VALID FILE TESTS
    # --------------------------------------------------

    def test_valid_txt_file(self):
        file_path = self.create_file()

        result = validate_uploaded_file(file_path)

        self.assertTrue(result["valid"])
        self.assertEqual(result["file_name"], "sample.txt")
        self.assertEqual(result["extension"], ".txt")
        self.assertEqual(result["file_size_bytes"], 13)

    def test_valid_pdf_file(self):
        file_path = self.create_file("sample.pdf", b"PDF content")

        result = validate_uploaded_file(file_path)

        self.assertTrue(result["valid"])
        self.assertEqual(result["extension"], ".pdf")

    def test_valid_docx_file(self):
        file_path = self.create_file("sample.docx", b"DOCX content")

        result = validate_uploaded_file(file_path)

        self.assertTrue(result["valid"])
        self.assertEqual(result["extension"], ".docx")

    def test_string_path(self):
        file_path = self.create_file()

        result = validate_uploaded_file(str(file_path))

        self.assertTrue(result["valid"])

    def test_uppercase_extension(self):
        file_path = self.create_file("sample.TXT")

        result = validate_uploaded_file(file_path)

        self.assertTrue(result["valid"])
        self.assertEqual(result["extension"], ".txt")

    # --------------------------------------------------
    # INVALID INPUT TESTS
    # --------------------------------------------------

    def test_empty_path(self):
        result = validate_uploaded_file("")

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "File path cannot be empty."
        )

    def test_whitespace_path(self):
        result = validate_uploaded_file("   ")

        self.assertFalse(result["valid"])

    def test_invalid_path_type(self):
        result = validate_uploaded_file(123)

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "Invalid file path."
        )

    def test_none_path(self):
        result = validate_uploaded_file(None)

        self.assertFalse(result["valid"])

    def test_missing_file(self):
        missing = self.test_dir / "missing.txt"

        result = validate_uploaded_file(missing)

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "File does not exist."
        )

    def test_unsupported_extension(self):
        file_path = self.create_file("sample.exe")

        result = validate_uploaded_file(file_path)

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "File type is not supported."
        )

    def test_empty_file(self):
        file_path = self.create_file(content=b"")

        result = validate_uploaded_file(file_path)

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "Uploaded file is empty."
        )

    def test_directory_rejected(self):
        directory = self.test_dir / "folder.txt"
        directory.mkdir()

        result = validate_uploaded_file(directory)

        self.assertFalse(result["valid"])

    # --------------------------------------------------
    # FILE SIZE TESTS
    # --------------------------------------------------

    def test_file_size_limit(self):
        file_path = self.create_file(content=b"123456")

        # Set maximum allowed size to zero MB.
        # The six-byte file must be rejected.
        with patch.dict(
            SECURITY_CONFIG,
            {"MAX_FILE_SIZE_MB": 0}
        ):
            result = validate_uploaded_file(file_path)

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "File exceeds maximum allowed size."
        )

    def test_file_at_size_limit(self):
        file_path = self.create_file(content=b"123456")

        # One MB limit allows this small file.
        with patch.dict(
            SECURITY_CONFIG,
            {"MAX_FILE_SIZE_MB": 1}
        ):
            result = validate_uploaded_file(file_path)

        self.assertTrue(result["valid"])

    def test_file_size_mb(self):
        file_path = self.create_file(content=b"123456")

        result = validate_uploaded_file(file_path)

        self.assertTrue(result["valid"])
        self.assertEqual(result["file_size_mb"], 0.0)

    # --------------------------------------------------
    # SECURITY TESTS
    # --------------------------------------------------

    def test_symlink_rejected(self):
        target = self.create_file()
        link = self.test_dir / "linked.txt"

        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest(
                "Symbolic links are not supported."
            )

        result = validate_uploaded_file(link)

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "Symbolic links are not allowed."
        )

    def test_permission_error(self):
        with patch(
            "ai_engine.upload_security.Path.resolve",
            side_effect=PermissionError
        ):
            result = validate_uploaded_file("sample.txt")

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "Permission denied."
        )

    def test_os_error(self):
        with patch(
            "ai_engine.upload_security.Path.resolve",
            side_effect=OSError
        ):
            result = validate_uploaded_file("sample.txt")

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "File path could not be validated."
        )

    def test_value_error(self):
        with patch(
            "ai_engine.upload_security.Path.resolve",
            side_effect=ValueError
        ):
            result = validate_uploaded_file("sample.txt")

        self.assertFalse(result["valid"])
        self.assertEqual(
            result["reason"],
            "File path could not be validated."
        )

    # --------------------------------------------------
    # RESULT VALIDATION TESTS
    # --------------------------------------------------

    def test_success_message(self):
        file_path = self.create_file()

        result = validate_uploaded_file(file_path)

        self.assertEqual(
            result["message"],
            "File passed security validation."
        )

    def test_result_contains_required_fields(self):
        file_path = self.create_file()

        result = validate_uploaded_file(file_path)

        expected_fields = {
            "valid",
            "file_name",
            "extension",
            "file_size_bytes",
            "file_size_mb",
            "message"
        }

        self.assertTrue(expected_fields.issubset(result.keys()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
