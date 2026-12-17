"""Lab-mode dev token issuer for seeded RBAC and tenant switcher."""

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.auth.jwt import create_access_token
from app.auth.rbac import SEEDED_TENANTS, VALID_ROLES
from app.core.config import get_settings
from app.core.errors import AppError

router = APIRouter(prefix="/auth", tags=["auth"])


class DevTokenRequest(BaseModel):
    tenant_slug: str = Field(default="tenant-a", pattern="^tenant-[ab]$")
    role: str = Field(default="analyst")
    actor_id: str | None = Field(default=None, max_length=120)


class DevTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    tenant_id: str
    tenant_slug: str
    role: str
    actor_id: str


@router.post("/dev-token", response_model=DevTokenResponse)
def issue_dev_token(body: DevTokenRequest) -> DevTokenResponse:
    """Issue a signed JWT for seeded demo tenants/roles when LAB_MODE=true."""
    settings = get_settings()
    if not settings.lab_mode:
        raise AppError(
            status_code=403,
            code="DEV_AUTH_DISABLED",
            message="Development token issuer is disabled outside LAB_MODE",
        )
    if body.role not in VALID_ROLES:
        raise AppError(
            status_code=422,
            code="INVALID_ROLE",
            message=f"Unsupported role '{body.role}'",
        )
    tenant_id = SEEDED_TENANTS[body.tenant_slug]
    actor_id = body.actor_id or f"{body.role}@{body.tenant_slug}.local"
    token = create_access_token(
        subject=actor_id,
        tenant_id=tenant_id,
        role=body.role,
    )
    return DevTokenResponse(
        access_token=token,
        tenant_id=str(tenant_id),
        tenant_slug=body.tenant_slug,
        role=body.role,
        actor_id=actor_id,
    )
