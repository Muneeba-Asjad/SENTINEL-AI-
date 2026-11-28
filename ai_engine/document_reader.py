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