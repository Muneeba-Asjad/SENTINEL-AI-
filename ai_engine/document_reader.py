from pathlib import Path
import fitz
from docx import Document
SUPPORTED_FORMATS = [".pdf", ".docx", ".txt"]
def read_txt(file_path):
    """
    Read text from a TXT file.
    """

    file_path = Path(file_path)

    with open(file_path, "r", encoding="utf-8-sig") as file:
        text = file.read()

    return text