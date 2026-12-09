# Meerab — Security & Cloud Module

## Included
- AES-256-GCM file encryption/decryption (`security/encryption.py`)
- SHA-256 file integrity checks (`security/hashing.py`)
- Environment-based local key loading (`security/key_management.py`)
- PBKDF2-SHA256 password hashing (`security/authentication.py`)
- Role-based permission checks (`security/access_control.py`)
- JSON Lines audit events with basic secret redaction (`security/audit_logs.py`)
- AWS S3 upload/download/metadata helpers (`cloud/aws_s3.py`)
- AWS KMS data-key generation/decryption (`cloud/aws_kms.py`)
- Cloud configuration validation (`cloud/cloud_security.py`)
- Concurrent file encryption for PDC demonstration (`parallel_processing/parallel_encryption.py`)
- Unit tests (`tests/test_security.py`)

## Install
```powershell
python -m pip install cryptography boto3 python-dotenv pytest
```

## Test
Run from the repository root:
```powershell
python -m pytest tests/test_security.py -v
```

## Important setup
1. Keep the S3 bucket private and enable S3 Block Public Access.
2. Use a least-privilege IAM role/user for the application.
3. Configure `AWS_REGION`, `AWS_S3_BUCKET`, and `AWS_KMS_KEY_ID` in a local `.env`.
4. Configure AWS credentials using an approved AWS profile or IAM role. Do not paste credentials into source files.
5. Never commit `.env`, real encryption keys, original confidential documents, or AWS credentials.
6. AWS functions require a real AWS account, correctly configured IAM permissions, an existing bucket, and a KMS key. Unit tests do not contact AWS.

## Integration note
These are reusable module functions. The FastAPI/backend owner should call them from the application's service layer and agree API request/response formats with the team before wiring them into endpoints.
