"""Identity and public key directory routes (Dev 2)."""

from datetime import datetime, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, Query

from app.auth.rbac import AuthContext, require_roles
from app.core.errors import AppError
from app.schemas.common import PaginatedResponse
from app.schemas.identity import (
    IdentityEnrollRequest,
    IdentityPublicBundleResponse,
    IdentityRevokeRequest,
    IdentityRotateRequest,
)

router = APIRouter(tags=["identities"])


@router.post("/identities", status_code=201, response_model=IdentityPublicBundleResponse)
def enroll_identity(
    body: IdentityEnrollRequest,
    _idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    _auth: AuthContext = Depends(require_roles("endpoint", "admin")),
) -> IdentityPublicBundleResponse:
    return IdentityPublicBundleResponse(
        id=uuid4(),
        email=body.email,
        profile=body.profile,
        fingerprint="stub-fingerprint",
        public_bundle=body.public_bundle,
        key_epoch=1,
        status="active",
        created_at=datetime.now(timezone.utc),
    )


@router.get("/identities", response_model=PaginatedResponse[IdentityPublicBundleResponse])
def list_identities(
    status: str | None = Query(default=None, max_length=32, description="e.g. active, revoked"),
    email: str | None = Query(default=None, min_length=2, max_length=255, description="Prefix match"),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=256),
    _auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
) -> PaginatedResponse[IdentityPublicBundleResponse]:
    """Tenant-scoped key directory listing. Public bundles and fingerprints only; never private keys."""
    _ = (status, email, limit, cursor)
    return PaginatedResponse(items=[], next_cursor=None, total=0)


@router.get("/keys/{identity}", response_model=IdentityPublicBundleResponse)
def lookup_key_bundle(
    identity: str,
    _auth: AuthContext = Depends(require_roles("endpoint", "analyst", "admin")),
) -> IdentityPublicBundleResponse:
    raise AppError(
        status_code=404,
        code="IDENTITY_NOT_FOUND",
        message=f"Identity '{identity}' not found",
    )


@router.post("/identities/{identity_id}/rotate", response_model=IdentityPublicBundleResponse)
def rotate_identity_key(
    identity_id: UUID,
    body: IdentityRotateRequest,
    _auth: AuthContext = Depends(require_roles("endpoint", "admin")),
) -> IdentityPublicBundleResponse:
    _ = body
    raise AppError(
        status_code=404,
        code="IDENTITY_NOT_FOUND",
        message=f"Identity {identity_id} not found",
    )


@router.post("/identities/{identity_id}/revoke", response_model=IdentityPublicBundleResponse)
def revoke_identity_key(
    identity_id: UUID,
    body: IdentityRevokeRequest,
    _auth: AuthContext = Depends(require_roles("admin")),
) -> IdentityPublicBundleResponse:
    _ = body
    raise AppError(
        status_code=404,
        code="IDENTITY_NOT_FOUND",
        message=f"Identity {identity_id} not found",
    )
