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