import hashlib
import hmac
from pathlib import Path


def calculate_sha256(file_path: str, chunk_size: int = 1024 * 1024) -> str:
    """Return the SHA-256 digest of a file without loading it all into memory."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_sha256(file_path: str, expected_hash: str) -> bool:
    """Compare a file's SHA-256 digest with a previously trusted digest."""
    actual = calculate_sha256(file_path)
    return hmac.compare_digest(actual.lower(), expected_hash.strip().lower())
