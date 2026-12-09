import hashlib
import pytest
from pathlib import Path
from security.encryption import generate_key, encrypt_file, decrypt_file
from security.hashing import calculate_sha256, verify_sha256
from security.authentication import hash_password, verify_password
from security.access_control import has_permission, require_permission
from security.audit_logs import write_audit_event


def test_encrypt_decrypt_round_trip(tmp_path):
    original = tmp_path / "original.txt"
    encrypted = tmp_path / "original.enc"
    restored = tmp_path / "restored.txt"
    original.write_text("SENTINEL test data", encoding="utf-8")
    key = generate_key()
    encrypt_file(str(original), str(encrypted), key)
    assert encrypted.read_bytes() != original.read_bytes()
    decrypt_file(str(encrypted), str(restored), key)
    assert restored.read_bytes() == original.read_bytes()


def test_wrong_key_fails(tmp_path):
    original = tmp_path / "original.txt"
    encrypted = tmp_path / "original.enc"
    restored = tmp_path / "restored.txt"
    original.write_text("private", encoding="utf-8")
    encrypt_file(str(original), str(encrypted), generate_key())
    with pytest.raises(Exception):
        decrypt_file(str(encrypted), str(restored), generate_key())


def test_sha256_verification(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_text("hello", encoding="utf-8")
    expected = hashlib.sha256(b"hello").hexdigest()
    assert calculate_sha256(str(file_path)) == expected
    assert verify_sha256(str(file_path), expected)
    assert not verify_sha256(str(file_path), "0" * 64)


def test_password_hash_and_verify():
    stored = hash_password("SafePassword123")
    assert verify_password("SafePassword123", stored)
    assert not verify_password("wrong-password", stored)


def test_role_permissions():
    assert has_permission("admin", "audit_view")
    assert has_permission("analyst", "upload")
    assert not has_permission("viewer", "download")
    with pytest.raises(PermissionError):
        require_permission("viewer", "download")


def test_audit_log_redacts_secrets(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    write_audit_event(
        "analyst01", "upload", "report.pdf",
        details={"api_key": "do-not-store", "result": "ok"},
        log_file=str(log_path)
    )
    content = log_path.read_text(encoding="utf-8")
    assert "do-not-store" not in content
    assert "[REDACTED]" in content
