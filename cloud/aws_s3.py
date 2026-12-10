import os
import boto3
from botocore.exceptions import BotoCoreError, ClientError


def _client():
    return boto3.client("s3", region_name=os.getenv("AWS_REGION"))


def upload_file(local_path: str, bucket: str, object_key: str) -> bool:
    """Upload to an existing private S3 bucket using the configured AWS identity."""
    try:
        _client().upload_file(
            local_path, bucket, object_key,
            ExtraArgs={"ServerSideEncryption": "AES256"}
        )
        return True
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"S3 upload failed: {exc}") from exc


def download_file(bucket: str, object_key: str, destination: str) -> str:
    try:
        _client().download_file(bucket, object_key, destination)
        return destination
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"S3 download failed: {exc}") from exc


def get_object_metadata(bucket: str, object_key: str) -> dict:
    try:
        response = _client().head_object(Bucket=bucket, Key=object_key)
        return {
            "content_length": response.get("ContentLength"),
            "content_type": response.get("ContentType"),
            "last_modified": response.get("LastModified").isoformat()
                if response.get("LastModified") else None,
            "server_side_encryption": response.get("ServerSideEncryption"),
        }
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"Could not read S3 metadata: {exc}") from exc
