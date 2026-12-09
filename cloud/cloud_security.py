import os
from dotenv import load_dotenv

load_dotenv()


def validate_cloud_configuration() -> dict:
    """Validate required configuration without printing or exposing credentials."""
    required = {
        "AWS_REGION": os.getenv("AWS_REGION"),
        "AWS_S3_BUCKET": os.getenv("AWS_S3_BUCKET"),
        "AWS_KMS_KEY_ID": os.getenv("AWS_KMS_KEY_ID"),
    }
    missing = [name for name, value in required.items() if not value]
    return {
        "configured": not missing,
        "missing": missing,
        "credentials_source": "AWS SDK default credential provider chain",
    }
