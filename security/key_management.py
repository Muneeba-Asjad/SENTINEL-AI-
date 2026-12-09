import base64
import os
from dotenv import load_dotenv
from .encryption import generate_key

load_dotenv()


def load_encryption_key() -> bytes:
    """Load a base64-encoded 32-byte key from SENTINEL_ENCRYPTION_KEY."""
    encoded = os.getenv("SENTINEL_ENCRYPTION_KEY")
    if not encoded:
        raise RuntimeError(
            "SENTINEL_ENCRYPTION_KEY is not set. Configure it in your local .env."
        )
    try:
        key = base64.b64decode(encoded, validate=True)
    except Exception as exc:
        raise ValueError("SENTINEL_ENCRYPTION_KEY must be valid base64") from exc
    if len(key) != 32:
        raise ValueError("SENTINEL_ENCRYPTION_KEY must decode to exactly 32 bytes")
    return key


def create_local_key_env_value() -> str:
    """Generate a key and return its base64 value for local secret configuration."""
    return base64.b64encode(generate_key()).decode("ascii")
