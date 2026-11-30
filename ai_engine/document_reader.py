
"""
SENTINEL AI
AI-Based Sensitive Data Detection & Cloud Protection System

Module: Document Reader

Purpose:
    Extract text and metadata from PDF, DOCX and TXT documents.
    Validate uploaded documents before AI analysis.
    Enforce secure file and extracted-text limits.
"""

# ============================================================
# 1. IMPORTS
# ============================================================

from pathlib import Path
from datetime import datetime, timezone
import logging

import pymupdf
from docx import Document

from ai_engine.upload_security import validate_uploaded_file
from ai_engine.security_config import (
    SECURITY_CONFIG,
    validate_text_input
)


# ============================================================
# 2. CONFIGURATION
# ============================================================

SUPPORTED_FORMATS = [".pdf", ".docx", ".txt"]

MAX_FILE_SIZE = 25 * 1024 * 1024  # 25 MB

MAX_TEXT_LENGTH = SECURITY_CONFIG["MAX_TEXT_LENGTH"]


# ============================================================
# 3. LOGGING CONFIGURATION
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

logger = logging.getLogger(__name__)


# ============================================================
# 4. DOCUMENT PATH HANDLING
# ============================================================

def get_file_path(file_path):
    """Convert input path into a standard Path object."""

    if not isinstance(file_path, (str, Path)):
        raise TypeError("File path must be a string or Path.")

    if not str(file_path).strip():
        raise ValueError("File path cannot be empty.")

    return Path(file_path).expanduser()


# ============================================================
# 5. DOCUMENT VALIDATION
# ============================================================

def validate_file_exists(file_path):
    """Check whether the document exists."""

    file_path = get_file_path(file_path)

    if not file_path.exists():
        raise FileNotFoundError(
            f"Document not found: {file_path}"
        )

    if not file_path.is_file():
        raise ValueError(
            "Provided path is not a regular file."
        )

    return True


def validate_file_format(file_path):
    """Check whether the document format is supported."""

    file_path = get_file_path(file_path)

    if file_path.suffix.lower() not in SUPPORTED_FORMATS:
        raise ValueError(
            f"Unsupported format: {file_path.suffix}. "
            f"Supported formats: {SUPPORTED_FORMATS}"
        )

    return True


def validate_file_not_empty(file_path):
    """Check whether the document is empty."""

    file_path = get_file_path(file_path)

    if file_path.stat().st_size == 0:
        raise ValueError("Document is empty.")

    return True


def validate_file_size(file_path):
    """Check whether document exceeds maximum size."""

    file_path = get_file_path(file_path)

    file_size = file_path.stat().st_size

    if file_size > MAX_FILE_SIZE:
        raise ValueError(
            "Document exceeds the 25 MB size limit."
        )

    return True


def validate_file(file_path):
    """
    Perform all document and upload security validations.

    Uses the centralized upload security validator.
    """

    file_path = get_file_path(file_path)

    # Reject symbolic links before processing.
    if file_path.is_symlink():
        raise ValueError(
            "Symbolic links are not allowed."
        )

    validate_file_exists(file_path)
    validate_file_format(file_path)
    validate_file_not_empty(file_path)
    validate_file_size(file_path)

    # Centralized security validation.
    security_result = validate_uploaded_file(file_path)

    if not security_result.get("valid"):
        raise ValueError(
            security_result.get(
                "reason",
                "Document failed security validation."
            )
        )

    logger.info(
        "Document security validation successful: %s",
        file_path.name
    )

    return True


# ============================================================
# 6. TXT DOCUMENT EXTRACTION
# ============================================================

def read_txt(file_path):
    """Read text from TXT documents."""

    file_path = get_file_path(file_path)

    validate_file(file_path)

    try:
        with file_path.open(
            "r",
            encoding="utf-8-sig"
        ) as file:

            text = file.read()

        logger.info(
            "TXT document read successfully: %s",
            file_path.name
        )

        return text

    except UnicodeDecodeError as error:

        logger.error(
            "Unable to decode TXT document: %s",
            file_path.name
        )

        raise ValueError(
            "TXT document contains unsupported text encoding."
        ) from error

    except OSError as error:

        logger.error(
            "Unable to read TXT document: %s",
            file_path.name
        )

        raise ValueError(
            "Unable to read the TXT document."
        ) from error


# ============================================================
# 7. PDF DOCUMENT EXTRACTION
# ============================================================

def read_pdf(file_path):
    """Extract text from PDF documents page by page."""

    file_path = get_file_path(file_path)

    validate_file(file_path)

    try:
        extracted_text = []

        with pymupdf.open(file_path) as pdf_document:

            if pdf_document.is_encrypted:
                raise ValueError(
                    "Encrypted PDF documents are not supported."
                )

            for page_number, page in enumerate(
                pdf_document,
                start=1
            ):

                extracted_text.append({
                    "page": page_number,
                    "text": page.get_text()
                })

        logger.info(
            "PDF document read successfully: %s",
            file_path.name
        )

        return extracted_text

    except ValueError:
        raise

    except Exception as error:

        logger.error(
            "PDF extraction failed: %s",
            file_path.name
        )

        raise ValueError(
            "Unable to extract text from PDF document."
        ) from error


# ============================================================
# 8. DOCX DOCUMENT EXTRACTION
# ============================================================

def read_docx(file_path):
    """Extract paragraphs and tables from DOCX documents."""

    file_path = get_file_path(file_path)

    validate_file(file_path)

    try:
        document = Document(file_path)

        extracted_text = []

        # Extract paragraphs.
        for paragraph in document.paragraphs:

            if paragraph.text.strip():

                extracted_text.append(
                    paragraph.text.strip()
                )

        # Extract tables.
        for table in document.tables:

            for row in table.rows:

                row_text = [
                    cell.text.strip()
                    for cell in row.cells
                ]

                if any(row_text):
                    extracted_text.append(
                        " | ".join(row_text)
                    )

        logger.info(
            "DOCX document read successfully: %s",
            file_path.name
        )

        return extracted_text

    except Exception as error:

        logger.error(
            "DOCX extraction failed: %s",
            file_path.name
        )

        raise ValueError(
            "Unable to extract text from DOCX document."
        ) from error


# ============================================================
# 9. TEXT NORMALIZATION
# ============================================================

def normalize_text(text):
    """Normalize extracted document text."""

    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    text = text.replace("\r\n", "\n")
    text = text.replace("\r", "\n")

    lines = [
        line.strip()
        for line in text.split("\n")
    ]

    return "\n".join(
        line for line in lines if line
    )


# ============================================================
# 10. EXTRACTED CONTENT VALIDATION
# ============================================================

def validate_extracted_content(text):
    """
    Validate extracted content.

    Checks:
        - Correct text type
        - Non-empty content
        - Maximum text length
    """

    if not isinstance(text, str):
        raise TypeError(
            "Extracted content must be a string."
        )

    validation = validate_text_input(text)

    if not validation.get("valid"):
        raise ValueError(
            validation.get(
                "reason",
                "Extracted document content is invalid."
            )
        )

    logger.info(
        "Extracted document content validated successfully."
    )

    return True


# ============================================================
# 11. UNIFIED DOCUMENT EXTRACTION
# ============================================================

def extract_text(file_path):
    """Extract text from PDF, DOCX or TXT documents."""

    file_path = get_file_path(file_path)

    validate_file(file_path)

    extension = file_path.suffix.lower()

    if extension == ".txt":

        text = read_txt(file_path)

    elif extension == ".pdf":

        extracted_data = read_pdf(file_path)

        text = "\n".join(
            page["text"]
            for page in extracted_data
        )

    elif extension == ".docx":

        extracted_data = read_docx(file_path)

        text = "\n".join(extracted_data)

    else:

        raise ValueError(
            "Unsupported document format."
        )

    normalized_text = normalize_text(text)

    validate_extracted_content(normalized_text)

    return normalized_text


# ============================================================
# 12. DOCUMENT METADATA EXTRACTION
# ============================================================

def get_document_metadata(file_path):
    """Extract basic and format-specific metadata."""

    file_path = get_file_path(file_path)

    validate_file(file_path)

    file_stats = file_path.stat()

    metadata = {
        "file_name": file_path.name,

        "file_extension": file_path.suffix.lower(),

        "file_size_bytes": file_stats.st_size,

        "file_size_kb": round(
            file_stats.st_size / 1024,
            2
        ),

        "last_modified": datetime.fromtimestamp(
            file_stats.st_mtime,
            tz=timezone.utc
        ).isoformat()
    }

    # PDF metadata.
    if file_path.suffix.lower() == ".pdf":

        try:
            with pymupdf.open(file_path) as pdf_document:

                metadata["page_count"] = len(pdf_document)

                metadata["pdf_metadata"] = (
                    pdf_document.metadata
                )

        except Exception as error:

            raise ValueError(
                "Unable to extract PDF metadata."
            ) from error

    # DOCX metadata.
    elif file_path.suffix.lower() == ".docx":

        try:
            document = Document(file_path)

            metadata["paragraph_count"] = len(
                document.paragraphs
            )

            metadata["table_count"] = len(
                document.tables
            )

        except Exception as error:

            raise ValueError(
                "Unable to extract DOCX metadata."
            ) from error

    logger.info(
        "Document metadata extracted: %s",
        file_path.name
    )

    return metadata


# ============================================================
# 13. DOCUMENT TEXT STATISTICS
# ============================================================

def get_text_statistics(text):
    """Calculate extracted document text statistics."""

    if not isinstance(text, str):
        raise TypeError(
            "Input must be a string."
        )

    words = text.split()

    lines = text.splitlines()

    paragraphs = [
        paragraph
        for paragraph in text.split("\n\n")
        if paragraph.strip()
    ]

    statistics = {
        "character_count": len(text),

        "word_count": len(words),

        "line_count": len(lines),

        "paragraph_count": len(paragraphs)
    }

    return statistics


# ============================================================
# 14. BATCH DOCUMENT EXTRACTION
# ============================================================

def extract_multiple_documents(file_paths):
    """Extract text from multiple documents safely."""

    if isinstance(file_paths, (str, Path)):
        raise TypeError(
            "Provide a list of document paths, not a single path."
        )

    results = []

    for file_path in file_paths:

        try:
            file_path = get_file_path(file_path)

            extracted_text = extract_text(file_path)

            results.append({
                "file_name": file_path.name,
                "status": "success",
                "text": extracted_text,
                "error": None
            })

        except Exception as error:

            # Avoid exposing document contents in logs.
            logger.error(
                "Batch extraction failed: %s",
                type(error).__name__
            )

            try:
                file_name = Path(file_path).name
            except (TypeError, ValueError, OSError):
                file_name = "Invalid file path"

            results.append({
                "file_name": file_name,
                "status": "failed",
                "text": None,
                "error": str(error)
            })

    return results


# ============================================================
# 15. COMPLETE DOCUMENT ANALYSIS
# ============================================================

def analyze_document(file_path):
    """Extract text, metadata and statistics."""

    try:
        file_path = get_file_path(file_path)

        # Validate file before any extraction.
        validate_file(file_path)

        extracted_text = extract_text(file_path)

        metadata = get_document_metadata(file_path)

        statistics = get_text_statistics(
            extracted_text
        )

        result = {
            "status": "success",
            "text": extracted_text,
            "metadata": metadata,
            "statistics": statistics
        }

        logger.info(
            "Document analysis completed: %s",
            file_path.name
        )

        return result

    except Exception as error:

        logger.error(
            "Document analysis failed: %s",
            type(error).__name__
        )

        try:
            file_name = Path(file_path).name
        except (TypeError, ValueError, OSError):
            file_name = "Invalid file path"

        return {
            "status": "failed",
            "file_name": file_name,
            "error": str(error)
        }


# ============================================================
# 16. COMMAND LINE INTERFACE
# ============================================================

def main():

    print("\n======================================")
    print("       SENTINEL AI DOCUMENT READER")
    print("======================================")

    file_path = input(
        "\nEnter document path: "
    ).strip().strip('"')

    try:
        result = analyze_document(file_path)

        if result["status"] == "success":

            print("\nDocument Analysis Successful!")

            print("\n--- DOCUMENT METADATA ---")

            for key, value in result["metadata"].items():
                print(f"{key}: {value}")

            print("\n--- TEXT STATISTICS ---")

            for key, value in result["statistics"].items():
                print(f"{key}: {value}")

            print("\n--- EXTRACTED TEXT ---")

            print(result["text"])

        else:
            print("\nDocument Analysis Failed!")
            print("Error:", result["error"])

    except KeyboardInterrupt:
        print("\nOperation cancelled by user.")

    except Exception as error:
        logger.exception(
            "Unexpected error in document reader."
        )

        print("\nUnexpected error:", error)


# ============================================================
# 17. PROGRAM ENTRY POINT
# ============================================================

if __name__ == "__main__":
    main()
