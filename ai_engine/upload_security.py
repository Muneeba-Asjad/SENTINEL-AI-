
"""
SENTINEL AI - Secure Document Upload Validator
"""

from pathlib import Path

from ai_engine.security_config import SECURITY_CONFIG


def validate_uploaded_file(file_path):
    """Validate document path, extension, size and file status."""

    try:
        if not isinstance(file_path, (str, Path)):
            return {
                "valid": False,
                "reason": "Invalid file path."
            }

        if not str(file_path).strip():
            return {
                "valid": False,
                "reason": "File path cannot be empty."
            }

        raw_path = Path(file_path).expanduser()

        if raw_path.is_symlink():
            return {
                "valid": False,
                "reason": "Symbolic links are not allowed."
            }

        path = raw_path.resolve(strict=True)

        if not path.is_file():
            return {
                "valid": False,
                "reason": "Path is not a regular file."
            }

        allowed_extensions = {
            ext.lower()
            for ext in SECURITY_CONFIG["ALLOWED_EXTENSIONS"]
        }

        if path.suffix.lower() not in allowed_extensions:
            return {
                "valid": False,
                "reason": "File type is not supported."
            }

        file_size = path.stat().st_size

        if file_size == 0:
            return {
                "valid": False,
                "reason": "Uploaded file is empty."
            }

        maximum_size = (
            SECURITY_CONFIG["MAX_FILE_SIZE_MB"]
            * 1024 * 1024
        )

        if file_size > maximum_size:
            return {
                "valid": False,
                "reason": "File exceeds maximum allowed size."
            }

        return {
            "valid": True,
            "file_name": path.name,
            "extension": path.suffix.lower(),
            "file_size_bytes": file_size,
            "file_size_mb": round(
                file_size / (1024 * 1024), 3
            ),
            "message": "File passed security validation."
        }

    except FileNotFoundError:
        return {
            "valid": False,
            "reason": "File does not exist."
        }

    except PermissionError:
        return {
            "valid": False,
            "reason": "Permission denied."
        }

    except (OSError, ValueError):
        return {
            "valid": False,
            "reason": "File path could not be validated."
        }


if __name__ == "__main__":

    print("SENTINEL AI - UPLOAD SECURITY VALIDATOR")

    test_file = input("Enter document path: ").strip().strip('"')

    result = validate_uploaded_file(test_file)

    for key, value in result.items():
        print(f"{key}: {value}")
