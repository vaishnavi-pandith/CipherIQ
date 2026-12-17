"""RBAC dependencies, seeded lab tenants/roles, and Fail-Closed access checks."""

from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth.jwt import decode_access_token
from app.core.errors import AppError

TENANT_A_ID = UUID("11111111-1111-4111-8111-111111111111")
TENANT_B_ID = UUID("22222222-2222-4222-8222-222222222222")

SEEDED_TENANTS: dict[str, UUID] = {
    "tenant-a": TENANT_A_ID,
    "tenant-b": TENANT_B_ID,
}

VALID_ROLES: frozenset[str] = frozenset(
    {"viewer", "analyst", "operator", "approver", "auditor", "admin", "endpoint"}
)

_bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthContext:
    """Verified actor and tenant derived exclusively from a validated token."""

    tenant_id: UUID
    actor_id: str
    role: str
    request_id: str


def parse_auth_token(token: str, request_id: str = "unknown") -> AuthContext:
    """Validate a raw bearer token string into an AuthContext."""
    claims = decode_access_token(token)
    try:
        tenant_id = UUID(str(claims["tenant_id"]))
    except ValueError as exc:
        raise AppError(
            status_code=401,
            code="UNAUTHENTICATED",
            message="Invalid tenant claim in token",
        ) from exc

    role = str(claims["role"])
    if role not in VALID_ROLES:
        raise AppError(
            status_code=403,
            code="POLICY_DENIED",
            message="Token carries an unrecognized role",
        )
    return AuthContext(
        tenant_id=tenant_id,
        actor_id=str(claims["sub"]),
        role=role,
        request_id=request_id,
    )


def get_current_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> AuthContext:
    """FastAPI dependency enforcing authenticated Bearer JWT."""
    if credentials is None or not credentials.credentials:
        raise AppError(
            status_code=401,
            code="UNAUTHENTICATED",
            message="Missing bearer authentication token",
        )
    request_id = getattr(request.state, "request_id", "unknown")
    return parse_auth_token(credentials.credentials, request_id=request_id)


def require_roles(*allowed_roles: str) -> Callable[[AuthContext], AuthContext]:
    """Return a FastAPI dependency enforcing role membership."""
    allowed = frozenset(allowed_roles)

    def _checker(auth: AuthContext = Depends(get_current_auth)) -> AuthContext:
        if auth.role not in allowed:
            raise AppError(
                status_code=403,
                code="POLICY_DENIED",
                message=f"Role '{auth.role}' is not authorized for this action",
            )
        return auth

    return _checker
