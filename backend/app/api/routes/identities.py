"""Identity and public key directory routes (Dev 2)."""

from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.config import get_settings
from app.core.database import get_db
from app.core.errors import AppError
from app.policies.key_directory import (
    enroll_identity as svc_enroll_identity,
)
from app.policies.key_directory import (
    list_identities as svc_list_identities,
)
from app.policies.key_directory import (
    lookup_active_key as svc_lookup_active_key,
)
from app.policies.key_directory import (
    revoke_identity as svc_revoke_identity,
)
from app.policies.key_directory import (
    rotate_identity as svc_rotate_identity,
)
from app.schemas.common import PaginatedResponse
from app.schemas.identity import (
    IdentityEnrollRequest,
    IdentityPublicBundleResponse,
    IdentityRevokeRequest,
    IdentityRotateRequest,
)

router = APIRouter(tags=["identities"])


def _parse_cursor(cursor: str | None) -> int:
    if cursor is None or cursor == "":
        return 0
    try:
        offset = int(cursor)
    except ValueError as exc:
        raise AppError(
            status_code=422,
            code="INVALID_CURSOR",
            message="Cursor must be a non-negative integer offset",
        ) from exc
    if offset < 0:
        raise AppError(
            status_code=422,
            code="INVALID_CURSOR",
            message="Cursor must be a non-negative integer offset",
        )
    return offset


@router.get("/identities", response_model=PaginatedResponse[IdentityPublicBundleResponse])
def list_identities(
    status: str | None = Query(default=None, max_length=32, description="e.g. active, revoked"),
    email: str | None = Query(
        default=None, min_length=2, max_length=255, description="Prefix match"
    ),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(default=None, max_length=256),
    auth: AuthContext = Depends(
        require_roles("viewer", "analyst", "operator", "auditor", "admin", "endpoint")
    ),
    db: Session = Depends(get_db),
) -> PaginatedResponse[IdentityPublicBundleResponse]:
    """Tenant-scoped key directory listing. Public bundles and fingerprints only; never private keys."""
    offset = _parse_cursor(cursor)
    try:
        items, total = svc_list_identities(
            db,
            auth=auth,
            status=status,
            email=email,
            limit=limit,
            offset=offset,
        )
    except OperationalError:
        if get_settings().lab_mode:
            return PaginatedResponse(items=[], next_cursor=None, total=0)
        raise
    return PaginatedResponse(
        items=[
            IdentityPublicBundleResponse.model_validate(item, from_attributes=True)
            for item in items
        ],
        next_cursor=str(offset + limit) if offset + limit < total else None,
        total=total,
    )


@router.post("/identities", status_code=201, response_model=IdentityPublicBundleResponse)
def enroll_identity(
    body: IdentityEnrollRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    auth: AuthContext = Depends(require_roles("endpoint", "admin")),
    db: Session = Depends(get_db),
) -> IdentityPublicBundleResponse:
    identity = svc_enroll_identity(
        db,
        auth=auth,
        body=body,
        idempotency_key=idempotency_key,
    )
    return IdentityPublicBundleResponse.model_validate(identity, from_attributes=True)


@router.get("/keys/{identity}", response_model=IdentityPublicBundleResponse)
def lookup_key_bundle(
    identity: str,
    auth: AuthContext = Depends(require_roles("endpoint", "analyst", "admin")),
    db: Session = Depends(get_db),
) -> IdentityPublicBundleResponse:
    record = svc_lookup_active_key(db, auth=auth, identity_ref=identity)
    return IdentityPublicBundleResponse.model_validate(record, from_attributes=True)


@router.post("/identities/{identity_id}/rotate", response_model=IdentityPublicBundleResponse)
def rotate_identity_key(
    identity_id: UUID,
    body: IdentityRotateRequest,
    auth: AuthContext = Depends(require_roles("endpoint", "admin")),
    db: Session = Depends(get_db),
) -> IdentityPublicBundleResponse:
    rotated = svc_rotate_identity(db, auth=auth, identity_id=identity_id, body=body)
    return IdentityPublicBundleResponse.model_validate(rotated, from_attributes=True)


@router.post("/identities/{identity_id}/revoke", response_model=IdentityPublicBundleResponse)
def revoke_identity_key(
    identity_id: UUID,
    body: IdentityRevokeRequest,
    auth: AuthContext = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> IdentityPublicBundleResponse:
    revoked = svc_revoke_identity(db, auth=auth, identity_id=identity_id, body=body)
    return IdentityPublicBundleResponse.model_validate(revoked, from_attributes=True)
