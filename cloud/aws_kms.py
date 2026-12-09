import os
import boto3
from botocore.exceptions import BotoCoreError, ClientError


def _client():
    return boto3.client("kms", region_name=os.getenv("AWS_REGION"))


def encrypt_data_key() -> dict:
    """Ask AWS KMS to generate a data key; return plaintext key and encrypted copy."""
    key_id = os.getenv("AWS_KMS_KEY_ID")
    if not key_id:
        raise RuntimeError("AWS_KMS_KEY_ID is not configured")
    try:
        result = _client().generate_data_key(KeyId=key_id, KeySpec="AES_256")
        return {
            "plaintext_key": result["Plaintext"],
            "encrypted_key": result["CiphertextBlob"],
            "key_id": result["KeyId"],
        }
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"KMS data-key generation failed: {exc}") from exc


def decrypt_data_key(encrypted_key: bytes) -> bytes:
    try:
        result = _client().decrypt(CiphertextBlob=encrypted_key)
        return result["Plaintext"]
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"KMS data-key decryption failed: {exc}") from exc
