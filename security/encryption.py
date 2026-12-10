from pathlib import Path
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_key() -> bytes:
    """Generate a new 256-bit AES key. Store it securely; never commit it."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_file(input_file: str, output_file: str, key: bytes) -> str:
    source = Path(input_file)
    if not source.is_file():
        raise FileNotFoundError(f"Input file not found: {source}")
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key")

    nonce = os.urandom(12)
    encrypted = AESGCM(key).encrypt(nonce, source.read_bytes(), None)
    target = Path(output_file)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"SNTL1" + nonce + encrypted)
    return str(target)


def decrypt_file(input_file: str, output_file: str, key: bytes) -> str:
    source = Path(input_file)
    if not source.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {source}")
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key")

    payload = source.read_bytes()
    if len(payload) < 33 or payload[:5] != b"SNTL1":
        raise ValueError("Invalid or unsupported encrypted file format")

    nonce, ciphertext = payload[5:17], payload[17:]
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    target = Path(output_file)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(plaintext)
    return str(target)
