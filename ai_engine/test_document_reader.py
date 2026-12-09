
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

import pymupdf
from docx import Document

from ai_engine import document_reader as reader


class TestDocumentReader(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def create_txt(self, name="sample.txt", content="Hello SENTINEL AI"):
        path = self.base_path / name
        path.write_text(content, encoding="utf-8")
        return path

    def create_docx(self):
        path = self.base_path / "sample.docx"
        document = Document()
        document.add_paragraph("SENTINEL AI document test")

        table = document.add_table(rows=1, cols=2)
        table.cell(0, 0).text = "Name"
        table.cell(0, 1).text = "Muneeba"

        document.save(path)
        return path

    def create_pdf(self):
        path = self.base_path / "sample.pdf"

        pdf = pymupdf.open()
        page = pdf.new_page()
        page.insert_text((72, 72), "SENTINEL AI PDF test")
        pdf.save(path)
        pdf.close()

        return path

    @patch.object(reader, "validate_uploaded_file",
                  return_value={"valid": True})
    def test_valid_file(self, mock_validator):
        path = self.create_txt()
        self.assertTrue(reader.validate_file(path))

    def test_get_file_path(self):
        path = reader.get_file_path("sample.txt")
        self.assertIsInstance(path, Path)

    def test_invalid_path_type(self):
        with self.assertRaises(TypeError):
            reader.get_file_path(123)

    def test_empty_path(self):
        with self.assertRaises(ValueError):
            reader.get_file_path(" ")

    def test_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            reader.validate_file_exists(
                self.base_path / "missing.txt"
            )

    def test_directory_is_not_file(self):
        with self.assertRaises(ValueError):
            reader.validate_file_exists(self.base_path)

    def test_supported_format(self):
        path = self.create_txt()
        self.assertTrue(reader.validate_file_format(path))

    def test_unsupported_format(self):
        path = self.base_path / "sample.exe"
        path.write_text("test")

        with self.assertRaises(ValueError):
            reader.validate_file_format(path)

    def test_empty_file(self):
        path = self.base_path / "empty.txt"
        path.write_text("")

        with self.assertRaises(ValueError):
            reader.validate_file_not_empty(path)

    def test_file_size_validation(self):
        path = self.create_txt()
        self.assertTrue(reader.validate_file_size(path))

    @patch.object(reader, "validate_uploaded_file",
                  return_value={
                      "valid": False,
                      "reason": "Test security rejection"
                  })
    def test_security_validation_rejection(self, mock_validator):
        path = self.create_txt()

        with self.assertRaises(ValueError):
            reader.validate_file(path)

    @patch.object(reader, "validate_file", return_value=True)
    def test_read_txt(self, mock_validation):
        path = self.create_txt(content="Hello SENTINEL")
        result = reader.read_txt(path)

        self.assertEqual(result, "Hello SENTINEL")

    @patch.object(reader, "validate_file", return_value=True)
    def test_read_docx(self, mock_validation):
        path = self.create_docx()
        result = reader.read_docx(path)

        self.assertTrue(any("SENTINEL AI" in item for item in result))
        self.assertTrue(any("Muneeba" in item for item in result))

    @patch.object(reader, "validate_file", return_value=True)
    def test_read_pdf(self, mock_validation):
        path = self.create_pdf()
        result = reader.read_pdf(path)

        self.assertEqual(len(result), 1)
        self.assertIn("SENTINEL AI", result[0]["text"])
        self.assertEqual(result[0]["page"], 1)

    def test_normalize_text(self):
        result = reader.normalize_text("  Hello  \r\n  World  \r")
        self.assertEqual(result, "Hello\nWorld")

    def test_normalize_text_invalid_input(self):
        with self.assertRaises(TypeError):
            reader.normalize_text(123)

    @patch.object(reader, "validate_text_input",
                  return_value={"valid": True})
    def test_validate_extracted_content(self, mock_validation):
        self.assertTrue(
            reader.validate_extracted_content("Valid document text")
        )

    @patch.object(reader, "validate_text_input",
                  return_value={
                      "valid": False,
                      "reason": "Text too long"
                  })
    def test_invalid_extracted_content(self, mock_validation):
        with self.assertRaises(ValueError):
            reader.validate_extracted_content("Some text")

    @patch.object(reader, "validate_file", return_value=True)
    def test_extract_txt(self, mock_validation):
        path = self.create_txt(content="  SENTINEL AI  ")
        result = reader.extract_text(path)

        self.assertEqual(result, "SENTINEL AI")

    @patch.object(reader, "validate_file", return_value=True)
    @patch.object(reader, "validate_text_input",
                  return_value={"valid": True})
    def test_extract_docx(self, mock_text, mock_file):
        path = self.create_docx()
        result = reader.extract_text(path)

        self.assertIn("SENTINEL AI", result)
        self.assertIn("Muneeba", result)

    @patch.object(reader, "validate_file", return_value=True)
    @patch.object(reader, "validate_text_input",
                  return_value={"valid": True})
    def test_extract_pdf(self, mock_text, mock_file):
        path = self.create_pdf()
        result = reader.extract_text(path)

        self.assertIn("SENTINEL AI", result)

    @patch.object(reader, "validate_file", return_value=True)
    def test_txt_metadata(self, mock_validation):
        path = self.create_txt()
        metadata = reader.get_document_metadata(path)

        self.assertEqual(metadata["file_name"], "sample.txt")
        self.assertEqual(metadata["file_extension"], ".txt")
        self.assertGreater(metadata["file_size_bytes"], 0)

    @patch.object(reader, "validate_file", return_value=True)
    def test_docx_metadata(self, mock_validation):
        path = self.create_docx()
        metadata = reader.get_document_metadata(path)

        self.assertEqual(metadata["paragraph_count"], 1)
        self.assertEqual(metadata["table_count"], 1)

    @patch.object(reader, "validate_file", return_value=True)
    def test_pdf_metadata(self, mock_validation):
        path = self.create_pdf()
        metadata = reader.get_document_metadata(path)

        self.assertEqual(metadata["page_count"], 1)
        self.assertIn("pdf_metadata", metadata)

    def test_text_statistics(self):
        result = reader.get_text_statistics("Hello world\nSENTINEL AI")

        self.assertEqual(result["character_count"], 23)
        self.assertEqual(result["word_count"], 4)
        self.assertEqual(result["line_count"], 2)

    def test_statistics_invalid_input(self):
        with self.assertRaises(TypeError):
            reader.get_text_statistics(None)

    @patch.object(reader, "extract_text", return_value="Sample text")
    def test_batch_extraction_success(self, mock_extract):
        path = self.create_txt()

        results = reader.extract_multiple_documents([path])

        self.assertEqual(results[0]["status"], "success")
        self.assertEqual(results[0]["text"], "Sample text")

    def test_batch_single_path_rejected(self):
        with self.assertRaises(TypeError):
            reader.extract_multiple_documents("sample.txt")

    def test_batch_extraction_failure(self):
        results = reader.extract_multiple_documents([
            self.base_path / "missing.txt"
        ])

        self.assertEqual(results[0]["status"], "failed")
        self.assertIsNone(results[0]["text"])

    @patch.object(reader, "validate_file", return_value=True)
    @patch.object(reader, "validate_text_input",
                  return_value={"valid": True})
    def test_complete_document_analysis(self, mock_text, mock_file):
        path = self.create_txt(content="SENTINEL AI test document")

        result = reader.analyze_document(path)

        self.assertEqual(result["status"], "success")
        self.assertIn("text", result)
        self.assertIn("metadata", result)
        self.assertIn("statistics", result)

    def test_document_analysis_failure(self):
        result = reader.analyze_document(
            self.base_path / "missing.txt"
        )

        self.assertEqual(result["status"], "failed")
        self.assertIn("error", result)


if __name__ == "__main__":
    unittest.main()
