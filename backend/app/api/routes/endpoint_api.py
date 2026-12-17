"""Endpoint metadata telemetry and signed policy snapshot routes (Dev 2)."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header

from app.auth.rbac import AuthContext, require_roles
from app.schemas.identity import (
    EndpointPolicySnapshotResponse,
    EndpointTelemetryRequest,
    EndpointTelemetryResponse,
)

router = APIRouter(tags=["endpoint"])


@router.post("/endpoint/telemetry", response_model=EndpointTelemetryResponse)
def ingest_endpoint_telemetry(
    body: EndpointTelemetryRequest,
    _idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    _auth: AuthContext = Depends(require_roles("endpoint")),
) -> EndpointTelemetryResponse:
    return EndpointTelemetryResponse(accepted=True, dedup_id=body.dedup_id)


@router.get("/endpoint/policies", response_model=EndpointPolicySnapshotResponse)
def get_endpoint_policies(
    _auth: AuthContext = Depends(require_roles("endpoint")),
) -> EndpointPolicySnapshotResponse:
    return EndpointPolicySnapshotResponse(
        policy_version=1,
        issued_at=datetime.now(timezone.utc),
        signature="stub-signature",
        policies=[],
    )
