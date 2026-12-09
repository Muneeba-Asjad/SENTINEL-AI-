from enum import Enum


class Role(str, Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


ROLE_PERMISSIONS = {
    Role.ADMIN: {"user_manage", "audit_view", "upload", "scan", "report_view", "download"},
    Role.ANALYST: {"upload", "scan", "report_view", "download"},
    Role.VIEWER: {"report_view"},
}


def has_permission(role: str, permission: str) -> bool:
    """Check whether a known role is allowed to perform an action."""
    try:
        normalized_role = Role(role.lower())
    except (ValueError, AttributeError):
        return False
    return permission in ROLE_PERMISSIONS[normalized_role]


def require_permission(role: str, permission: str) -> None:
    """Raise PermissionError when the role is not authorized."""
    if not has_permission(role, permission):
        raise PermissionError(f"Role '{role}' is not allowed to: {permission}")
