"""JWT issuance and validation helpers."""

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

import jwt
from jwt import InvalidTokenError

from app.core.config import get_settings
from app.core.errors import AppError


def create_access_token(
    *,
    subject: str,
    tenant_id: UUID,
    role: str,
    ttl_minutes: int | None = None,
) -> str:
    """Issue a signed HS256 JWT with issuer, audience, expiry, tenant_id, and role."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    exp_delta = timedelta(minutes=ttl_minutes or settings.auth_token_ttl_minutes)
    payload: dict[str, Any] = {
        "iss": settings.auth_issuer,
        "aud": settings.auth_audience,
        "sub": subject,
        "tenant_id": str(tenant_id),
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + exp_delta).timestamp()),
    }
    return jwt.encode(payload, settings.auth_secret_key, algorithm="HS256")


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a signed JWT; raises AppError 401 on failure."""
    settings = get_settings()
    try:
        claims = jwt.decode(
            token,
            settings.auth_secret_key,
            algorithms=["HS256"],
            issuer=settings.auth_issuer,
            audience=settings.auth_audience,
        )
    except InvalidTokenError as exc:
        raise AppError(
            status_code=401,
            code="UNAUTHENTICATED",
            message="Invalid or expired authentication token",
        ) from exc

    if not claims.get("sub") or not claims.get("tenant_id") or not claims.get("role"):
        raise AppError(
            status_code=401,
            code="UNAUTHENTICATED",
            message="Token missing required identity claims",
        )
    return claims
