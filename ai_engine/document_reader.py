"""
SENTINEL AI
AI-Based Sensitive Data Detection & Cloud Protection System

Module: Document Reader

Purpose:
    Extract text and metadata from PDF, DOCX and TXT documents.
"""
# Import required libraries
from pathlib import Path
from datetime import datetime, timezone
import logging

import fitz
from docx import Document
# Supported document formats
SUPPORTED_FORMATS = [".pdf", ".docx", ".txt"]
# Maximum allowed document size: 25 MB
MAX_FILE_SIZE = 25 * 1024 * 1024
# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

logger = logging.getLogger(__name__)
# Convert input path into a standard Path object
def get_file_path(file_path):
    return Path(file_path)

# Check whether the document exists
def validate_file_exists(file_path):
    file_path = get_file_path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(f"Document not found: {file_path}")

    if not file_path.is_file():
        raise ValueError("Provided path is not a file.")

    return True

# Check whether the document format is supported
def validate_file_format(file_path):
    file_path = get_file_path(file_path)

    if file_path.suffix.lower() not in SUPPORTED_FORMATS:
        raise ValueError(
            f"Unsupported format: {file_path.suffix}. "
            f"Supported formats: {SUPPORTED_FORMATS}"
        )

    return True
# Check whether the document is empty
def validate_file_not_empty(file_path):
    file_path = get_file_path(file_path)

    if file_path.stat().st_size == 0:
        raise ValueError("Document is empty.")

    return True
# Check whether the document exceeds the maximum allowed size
def validate_file_size(file_path):
    file_path = get_file_path(file_path)

    file_size = file_path.stat().st_size

    if file_size > MAX_FILE_SIZE:
        raise ValueError("Document exceeds the 25 MB size limit.")

    return True
# Perform all basic document validations
def validate_file(file_path):
    file_path = get_file_path(file_path)

    validate_file_exists(file_path)
    validate_file_format(file_path)
    validate_file_not_empty(file_path)
    validate_file_size(file_path)

    logger.info("Document validation successful: %s", file_path.name)

    return True

# Read text from TXT documents
def read_txt(file_path):
    file_path = get_file_path(file_path)

    validate_file(file_path)

    with open(file_path, "r", encoding="utf-8") as file:
        text = file.read()

    logger.info("TXT document read successfully: %s", file_path.name)

    return text
with open(file_path, "r", encoding="utf-8") as file:

    with open(file_path, "r", encoding="utf-8-sig") as file:



        # Read text from TXT documents with error handling
def read_txt(file_path):
    file_path = get_file_path(file_path)

    validate_file(file_path)

    try:
        with open(file_path, "r", encoding="utf-8-sig") as file:
            text = file.read()

        logger.info("TXT document read successfully: %s", file_path.name)
        return text

    except UnicodeDecodeError as error:
        logger.error("Unable to decode TXT document: %s", file_path.name)
        raise ValueError("TXT document contains unsupported text encoding.") from error

    except OSError as error:
        logger.error("Unable to read TXT document: %s", file_path.name)
        raise ValueError("Unable to read the TXT document.") from error

    

    # Read text from PDF documents
def read_pdf(file_path):
    file_path = get_file_path(file_path)

    validate_file(file_path)

    try:
        pdf_document = fitz.open(file_path)
        extracted_text = []

        for page in pdf_document:
            extracted_text.append(page.get_text())

        pdf_document.close()

        logger.info("PDF document read successfully: %s", file_path.name)

        retextracted_text.append({
    "page": page.number + 1,
    "text": page.get_text()
})

        # Read PDF documents safely using automatic resource handling
def read_pdf(file_path):
    file_path = get_file_path(file_path)

    validate_file(file_path)

    try:
        extracted_text = []

        with fitz.open(file_path) as pdf_document:

            for page_number, page in enumerate(pdf_document, start=1):
                extracted_text.append({
                    "page": page_number,
                    "text": page.get_text()
                })

        logger.info("PDF document read successfully: %s", file_path.name)

        return extracted_text

    except Exception as error:
        logger.error("PDF extraction failed: %s", file_path.name)
        raise ValueError("Unable to extract text from PDF document.") from error

    # Read text from DOCX documents
def read_docx(file_path):
    file_path = get_file_path(file_path)

    validate_file(file_path)

    try:
        document = Document(file_path)

        extracted_text = []

        for paragraph in document.paragraphs:
            if paragraph.text.strip():
                extracted_text.append(paragraph.text)

        logger.info("DOCX document read successfully: %s", file_path.name)

        return extracted_text

    except Exception as error:
        logger.error("DOCX extraction failed: %s", file_path.name)
        raise ValueError("Unable to extract text from DOCX document.") from error
    extracted_text.append(paragraph.text.strip())

            # Extract text from document tables
        for table in document.tables:
            for row in table.rows:
                row_text = [
                    cell.text.strip() for cell in row.cells
                ]

                extracted_text.append(" | ".join(row_text))# Normalize extracted document text
def normalize_text(text):
    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    text = text.replace("\r\n", "\n")
    text = text.replace("\r", "\n")

    lines = [line.strip() for line in text.split("\n")]

    return "\n".join(line for line in lines if line)# Unified interface for document text extraction
def extract_text(file_path):
    file_path = get_file_path(file_path)

    validate_file(file_path)

    extension = file_path.suffix.lower()

    if extension == ".txt":
        extracted_data = read_txt(file_path)
        text = extracted_data

    elif extension == ".pdf":
        extracted_data = read_pdf(file_path)
        text = "\n".join(
            page["text"] for page in extracted_data
        )

    elif extension == ".docx":
        extracted_data = read_docx(file_path)
        text = "\n".join(extracted_data)

    else:
        raise ValueError("Unsupported document format.")

    return normalize_text(text)
# Validate extracted document content
def validate_extracted_content(text):
    if not isinstance(text, str):
        raise TypeError("Extracted content must be a string.")

    if not text.strip():
        raise ValueError("No readable text found in document.")

    logger.info("Extracted document content validated successfully.")

    return True
normalized_text = normalize_text(text)
validate_extracted_content(normalized_text)

return normalized_text

# Extract basic document metadata
def get_document_metadata(file_path):
    file_path = get_file_path(file_path)

    validate_file(file_path)

    file_stats = file_path.stat()

    metadata = {
        "file_name": file_path.name,
        "file_extension": file_path.suffix.lower(),
        "file_size_bytes": file_stats.st_size,
        "file_size_kb": round(file_stats.st_size / 1024, 2),
        "last_modified": datetime.fromtimestamp(
            file_stats.st_mtime,
            tz=timezone.utc
        ).isoformat()
    }

    logger.info("Document metadata extracted: %s", file_path.name)

    return metadata
    if file_path.suffix.lower() == ".pdf":
        with fitz.open(file_path) as pdf_document:
            metadata["page_count"] = len(pdf_document)
            metadata["pdf_metadata"] = pdf_document.metadata
                elif file_path.suffix.lower() == ".docx":
        document = Document(file_path)

        metadata["paragraph_count"] = len(document.paragraphs)
        metadata["table_count"] = len(document.tables)
        # Calculate extracted document text statistics
def get_text_statistics(text):
    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    words = text.split()
    lines = text.splitlines()
    paragraphs = [
        paragraph for paragraph in text.split("\n\n")
        if paragraph.strip()
    ]

    statistics = {
        "character_count": len(text),
        "word_count": len(words),
        "line_count": len(lines),
        "paragraph_count": len(paragraphs)
    }

    return statistics