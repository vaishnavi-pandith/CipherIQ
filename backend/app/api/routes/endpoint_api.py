"""Endpoint metadata telemetry and signed policy snapshot routes (Dev 2)."""

from uuid import NAMESPACE_URL, uuid5

from fastapi import APIRouter, Depends, Header
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.database import get_db
from app.core.errors import AppError
from app.models.tables import AuditLog
from app.outbox import emit_outbox_event
from app.policies.engine import PolicyEngine
from app.schemas.identity import (
    EndpointPolicySnapshotResponse,
    EndpointTelemetryRequest,
    EndpointTelemetryResponse,
)

router = APIRouter(tags=["endpoint"])
_engine = PolicyEngine()


@router.post("/endpoint/telemetry", response_model=EndpointTelemetryResponse)
def ingest_endpoint_telemetry(
    body: EndpointTelemetryRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    auth: AuthContext = Depends(require_roles("endpoint")),
    db: Session = Depends(get_db),
) -> EndpointTelemetryResponse:
    dedup_resource = f"endpoint_telemetry:{body.dedup_id}"
    existing = (
        db.query(AuditLog)
        .filter(
            AuditLog.tenant_id == auth.tenant_id,
            AuditLog.action == "endpoint.telemetry",
            AuditLog.resource == dedup_resource,
        )
        .first()
    )
    if existing is not None:
        if (
            existing.details.get("message_id") != body.message_id
            or existing.details.get("outcome") != body.outcome
        ):
            raise AppError(
                status_code=409,
                code="IDEMPOTENCY_CONFLICT",
                message="Telemetry dedup_id reused with conflicting payload",
            )
        return EndpointTelemetryResponse(accepted=True, dedup_id=body.dedup_id)

    db.add(
        AuditLog(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            action="endpoint.telemetry",
            resource=dedup_resource,
            outcome=body.outcome,
            correlation_id=auth.request_id,
            details={
                "dedup_id": body.dedup_id,
                "idempotency_key": idempotency_key,
                "endpoint_id": body.endpoint_id,
                "message_id": body.message_id,
                "profile": body.profile,
                "outcome": body.outcome,
                "policy_version": body.policy_version,
                "reason": body.reason,
            },
        )
    )
    agg_id = uuid5(NAMESPACE_URL, f"{auth.tenant_id}:{body.dedup_id}")
    emit_outbox_event(
        db,
        tenant_id=auth.tenant_id,
        event_type=f"message.{body.outcome}",
        aggregate_id=agg_id,
        revision=1,
        actor_id=auth.actor_id,
        correlation_id=auth.request_id,
        payload={
            "endpoint_id": body.endpoint_id,
            "message_id": body.message_id,
            "profile": body.profile,
            "outcome": body.outcome,
            "policy_version": body.policy_version,
            "reason": body.reason,
        },
    )
    db.commit()
    return EndpointTelemetryResponse(accepted=True, dedup_id=body.dedup_id)


@router.get("/endpoint/policies", response_model=EndpointPolicySnapshotResponse)
def get_endpoint_policies(
    auth: AuthContext = Depends(require_roles("endpoint")),
    db: Session = Depends(get_db),
) -> EndpointPolicySnapshotResponse:
    snapshot = _engine.build_signed_endpoint_snapshot(db, tenant_id=auth.tenant_id)
    return EndpointPolicySnapshotResponse.model_validate(snapshot)
