"""Verify signed, metadata-only lab evidence against separately provisioned trust anchors."""

from __future__ import annotations

import json
from datetime import timezone
from typing import Literal
from uuid import UUID

import jwt
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext
from app.core.config import get_settings
from app.core.errors import AppError
from app.models.tables import ActionExecution, AuditLog


class ReceiptClaims(BaseModel):
    model_config = ConfigDict(extra="forbid")
    iss: str = Field(min_length=1, max_length=200)
    aud: Literal["cipheriq-verification"]
    sub: str = Field(min_length=1, max_length=200)
    iat: int
    exp: int
    jti: str = Field(min_length=8, max_length=128)
    tenant_id: UUID
    action_id: UUID
    target_asset_id: UUID
    kind: Literal["sender", "recipient", "observer"]
    message_id: str = Field(min_length=1, max_length=128)
    payload_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    profile: Literal["HYBRID_PQC_V1"]
    policy_version: int = Field(ge=1)
    # Observer attests only controlled-lab negative and relay checks; the other
    # statements attest local protect or authenticated open respectively.
    outcome: Literal["protected", "verified", "lab_checks_passed"]
    synthetic: Literal[True]
    tamper_rejected: bool | None = None
    wrong_key_rejected: bool | None = None
    relay_ciphertext_only: bool | None = None
    recipient_capable: bool | None = None


def validated_receipt(token: str, *, tenant_id: UUID, actor_id: str) -> ReceiptClaims:
    """Reject malformed, expired, unpinned, mis-scoped or incorrectly signed JWS."""
    try:
        keys = json.loads(get_settings().verification_receipt_public_keys)
        configured = keys[actor_id]
        if configured["tenant_id"] != str(tenant_id):
            raise ValueError("tenant mismatch")
        payload = jwt.decode(
            token,
            configured["public_key"],
            algorithms=["EdDSA"],
            audience="cipheriq-verification",
            options={"require": ["iss", "aud", "sub", "iat", "exp", "jti"]},
        )
        claims = ReceiptClaims.model_validate(payload)
        if (
            claims.iss != actor_id
            or claims.sub != actor_id
            or claims.tenant_id != tenant_id
            or claims.kind != configured["kind"]
            or str(claims.target_asset_id) not in configured["target_asset_ids"]
        ):
            raise ValueError("subject or kind mismatch")
        expected = {
            "sender": "protected",
            "recipient": "verified",
            "observer": "lab_checks_passed",
        }
        if claims.outcome != expected[claims.kind] or claims.exp - claims.iat > 600:
            raise ValueError("invalid outcome or lifetime")
        return claims
    except (KeyError, TypeError, ValueError, jwt.PyJWTError, ValidationError) as exc:
        raise AppError(
            status_code=400,
            code="INVALID_VERIFICATION_RECEIPT",
            message="Receipt is invalid, expired, or not issued by a trusted identity",
        ) from exc


def ingest_receipt(db: Session, *, token: str, auth: AuthContext) -> None:
    claims = validated_receipt(token, tenant_id=auth.tenant_id, actor_id=auth.actor_id)
    action = (
        db.query(ActionExecution)
        .filter_by(id=claims.action_id, tenant_id=auth.tenant_id)
        .first()
    )
    if action is None:
        raise AppError(
            status_code=404, code="ACTION_NOT_FOUND", message="Action not found"
        )
    created = action.created_at
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    if claims.iat < int(created.timestamp()) or action.status != "completed":
        raise AppError(
            status_code=400,
            code="INVALID_VERIFICATION_RECEIPT",
            message="Receipt predates action",
        )
    resource = f"verification-receipt:{claims.jti}"
    existing = (
        db.query(AuditLog)
        .filter_by(
            tenant_id=auth.tenant_id, action="verification.receipt", resource=resource
        )
        .first()
    )
    if existing is not None:
        if existing.details.get("token") != token:
            raise AppError(
                status_code=409,
                code="RECEIPT_REPLAY",
                message="Receipt identifier already used",
            )
        return
    db.add(
        AuditLog(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            action="verification.receipt",
            resource=resource,
            outcome="accepted",
            correlation_id=auth.request_id,
            details={
                "token": token,
                "action_id": str(claims.action_id),
                "kind": claims.kind,
            },
        )
    )
    db.commit()


def collect_receipts(
    db: Session, *, tenant_id: UUID, action: ActionExecution
) -> list[ReceiptClaims]:
    rows = (
        db.query(AuditLog)
        .filter_by(
            tenant_id=tenant_id, action="verification.receipt", outcome="accepted"
        )
        .all()
    )
    valid = []
    for row in rows:
        if row.details.get("action_id") != str(action.id):
            continue
        try:
            claim = validated_receipt(
                row.details["token"], tenant_id=tenant_id, actor_id=row.actor_id
            )
            if claim.action_id == action.id:
                valid.append(claim)
        except (AppError, KeyError):
            continue
    return valid
