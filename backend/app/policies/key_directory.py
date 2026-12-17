"""Central public-key directory with PoP, key rotation, revocation, and zero private-key custody (KEY-01)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any
from uuid import UUID

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext
from app.core.errors import AppError
from app.models.tables import AuditLog, Identity
from app.outbox import emit_outbox_event
from app.schemas.identity import (
    IdentityEnrollRequest,
    IdentityRevokeRequest,
    IdentityRotateRequest,
)

ALLOWED_PROFILES: frozenset[str] = frozenset({"HYBRID_PQC_V1", "CLASSICAL_LEGACY"})

FORBIDDEN_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "private_key",
        "secret_key",
        "kem_sk",
        "sig_sk",
        "x25519_sk",
        "ml_kem_sk",
        "ml_dsa_sk",
        "ed25519_sk",
        "seed",
        "mnemonic",
        "passphrase",
    }
)


def _scan_for_private_keys(obj: Any) -> None:
    if isinstance(obj, dict):
        for key, val in obj.items():
            if str(key).strip().lower() in FORBIDDEN_SECRET_KEYS:
                raise AppError(
                    status_code=422,
                    code="PRIVATE_KEY_FORBIDDEN",
                    message=f"Central directory never accepts private key field '{key}'",
                )
            _scan_for_private_keys(val)
    elif isinstance(obj, list):
        for item in obj:
            _scan_for_private_keys(item)


def compute_bundle_fingerprint(public_bundle: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex fingerprint of a public key bundle."""
    canonical = json.dumps(public_bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def compute_lab_pop(email: str, profile: str, public_bundle: dict[str, Any]) -> str:
    """Deterministic lab proof-of-possession token bound to email, profile, and bundle."""
    norm_email = email.strip().lower()
    fingerprint = compute_bundle_fingerprint(public_bundle)
    challenge = f"cipheriq-pop-v1:{norm_email}:{profile}:{fingerprint}".encode()
    return f"sha256:{hashlib.sha256(challenge).hexdigest()}"


def validate_public_bundle(public_bundle: dict[str, Any], profile: str) -> str:
    """Reject empty bundles, private key fields, or unknown cryptographic profiles."""
    if not public_bundle:
        raise AppError(
            status_code=422,
            code="INVALID_PUBLIC_BUNDLE",
            message="Public key bundle cannot be empty",
        )
    if profile not in ALLOWED_PROFILES:
        raise AppError(
            status_code=422,
            code="UNSUPPORTED_PROFILE",
            message=f"Unsupported cryptographic profile '{profile}'",
        )
    _scan_for_private_keys(public_bundle)
    return compute_bundle_fingerprint(public_bundle)


def _load_ed25519_key(raw_key: Any) -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError as exc:
        raise AppError(
            status_code=501,
            code="ED25519_UNAVAILABLE",
            message="Ed25519 verification dependency is not installed in this runtime",
        ) from exc

    if not isinstance(raw_key, str) or not raw_key.strip():
        raise AppError(
            status_code=400,
            code="INVALID_PROOF_OF_POSSESSION",
            message="Bundle missing valid ed25519_pk for Ed25519 proof of possession",
        )
    text = raw_key.strip()
    try:
        if "BEGIN PUBLIC KEY" in text:
            loaded = load_pem_public_key(text.encode("utf-8"))
            if not isinstance(loaded, Ed25519PublicKey):
                raise TypeError("Not an Ed25519 key")
            return loaded
        raw_bytes = base64.b64decode(text, validate=True)
        return Ed25519PublicKey.from_public_bytes(raw_bytes)
    except Exception as exc:
        raise AppError(
            status_code=400,
            code="INVALID_PROOF_OF_POSSESSION",
            message="Malformed ed25519_pk in public bundle",
        ) from exc


def verify_proof_of_possession(
    *,
    email: str,
    profile: str,
    public_bundle: dict[str, Any],
    fingerprint: str,
    proof_of_possession: str,
) -> None:
    """Verify PoP challenge bound to normalized email, profile, and bundle fingerprint."""
    norm_email = email.strip().lower()
    challenge = f"cipheriq-pop-v1:{norm_email}:{profile}:{fingerprint}".encode()

    if proof_of_possession.startswith("ed25519:"):
        try:
            from cryptography.exceptions import InvalidSignature
        except ImportError as exc:
            raise AppError(
                status_code=501,
                code="ED25519_UNAVAILABLE",
                message="Ed25519 verification dependency is not installed in this runtime",
            ) from exc

        sig_b64 = proof_of_possession.removeprefix("ed25519:")
        pub_key = _load_ed25519_key(public_bundle.get("ed25519_pk"))
        try:
            sig_bytes = base64.b64decode(sig_b64, validate=True)
            pub_key.verify(sig_bytes, challenge)
            return
        except (ValueError, InvalidSignature) as exc:
            raise AppError(
                status_code=400,
                code="INVALID_PROOF_OF_POSSESSION",
                message="Ed25519 proof-of-possession signature verification failed",
            ) from exc

    if proof_of_possession.startswith("sha256:"):
        supplied = proof_of_possession.removeprefix("sha256:").strip().lower()
        expected = hashlib.sha256(challenge).hexdigest()
        if hmac.compare_digest(supplied, expected):
            return
        raise AppError(
            status_code=400,
            code="INVALID_PROOF_OF_POSSESSION",
            message="Proof-of-possession digest mismatch",
        )

    raise AppError(
        status_code=400,
        code="INVALID_PROOF_OF_POSSESSION",
        message="Unsupported or invalid proof-of-possession format",
    )


def enroll_identity(
    db: Session,
    *,
    auth: AuthContext,
    body: IdentityEnrollRequest,
    idempotency_key: str | None = None,
) -> Identity:
    """Enroll an authenticated email identity public bundle into the tenant directory."""
    norm_email = body.email.strip().lower()
    fingerprint = validate_public_bundle(body.public_bundle, body.profile)
    verify_proof_of_possession(
        email=norm_email,
        profile=body.profile,
        public_bundle=body.public_bundle,
        fingerprint=fingerprint,
        proof_of_possession=body.proof_of_possession,
    )

    if idempotency_key:
        idem_resource = f"identity_enroll_idem:{idempotency_key}"
        prior = (
            db.query(AuditLog)
            .filter(
                AuditLog.tenant_id == auth.tenant_id,
                AuditLog.action == "identity.enrolled",
                AuditLog.resource == idem_resource,
            )
            .first()
        )
        if prior is not None:
            prior_fp = str(prior.details.get("fingerprint", ""))
            prior_email = str(prior.details.get("email", ""))
            if prior_fp != fingerprint or prior_email != norm_email:
                raise AppError(
                    status_code=409,
                    code="IDEMPOTENCY_CONFLICT",
                    message="Idempotency-Key reused with different identity enrollment payload",
                )
            existing_id = UUID(str(prior.details["identity_id"]))
            existing_row = (
                db.query(Identity)
                .filter(Identity.tenant_id == auth.tenant_id, Identity.id == existing_id)
                .first()
            )
            if existing_row is not None:
                return existing_row

    existing_active = (
        db.query(Identity)
        .filter(
            Identity.tenant_id == auth.tenant_id,
            Identity.email == norm_email,
            Identity.status == "active",
        )
        .first()
    )
    if existing_active is not None:
        raise AppError(
            status_code=409,
            code="IDENTITY_ALREADY_EXISTS",
            message=f"Active identity already enrolled for '{norm_email}'; use rotate instead",
        )

    max_epoch = (
        db.query(func.max(Identity.key_epoch))
        .filter(Identity.tenant_id == auth.tenant_id, Identity.email == norm_email)
        .scalar()
    )
    next_epoch = int(max_epoch or 0) + 1

    identity = Identity(
        tenant_id=auth.tenant_id,
        email=norm_email,
        profile=body.profile,
        fingerprint=fingerprint,
        public_bundle=body.public_bundle,
        key_epoch=next_epoch,
        status="active",
    )
    db.add(identity)
    db.flush()

    db.add(
        AuditLog(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            action="identity.enrolled",
            resource=f"identity_enroll_idem:{idempotency_key}" if idempotency_key else f"identity:{identity.id}",
            outcome="success",
            correlation_id=auth.request_id,
            details={
                "identity_id": str(identity.id),
                "email": norm_email,
                "profile": body.profile,
                "fingerprint": fingerprint,
                "key_epoch": next_epoch,
            },
        )
    )
    emit_outbox_event(
        db,
        tenant_id=auth.tenant_id,
        event_type="identity.enrolled",
        aggregate_id=identity.id,
        revision=next_epoch,
        actor_id=auth.actor_id,
        correlation_id=auth.request_id,
        payload={
            "identity_id": str(identity.id),
            "email": norm_email,
            "profile": body.profile,
            "fingerprint": fingerprint,
            "key_epoch": next_epoch,
            "status": "active",
        },
    )
    db.commit()
    db.refresh(identity)
    return identity


def list_identities(
    db: Session,
    *,
    auth: AuthContext,
    status: str | None = None,
    email: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Identity], int]:
    """List tenant-scoped public identity records."""
    query = db.query(Identity).filter(Identity.tenant_id == auth.tenant_id)
    if status:
        query = query.filter(Identity.status == status)
    if email:
        query = query.filter(Identity.email.startswith(email.strip().lower()))
    total = query.count()
    items = (
        query.order_by(Identity.created_at.desc(), Identity.key_epoch.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return items, total


def lookup_active_key(
    db: Session,
    *,
    auth: AuthContext,
    identity_ref: str,
) -> Identity:
    """Resolve active public key bundle by email or UUID strictly within tenant scope."""
    query = db.query(Identity).filter(Identity.tenant_id == auth.tenant_id)
    parsed_uuid: UUID | None = None
    try:
        parsed_uuid = UUID(identity_ref)
    except ValueError:
        parsed_uuid = None

    if parsed_uuid is not None:
        rows = (
            query.filter(Identity.id == parsed_uuid)
            .order_by(Identity.key_epoch.desc())
            .all()
        )
    else:
        norm_email = identity_ref.strip().lower()
        rows = (
            query.filter(Identity.email == norm_email)
            .order_by(Identity.key_epoch.desc())
            .all()
        )

    if not rows:
        raise AppError(
            status_code=404,
            code="IDENTITY_NOT_FOUND",
            message=f"Identity '{identity_ref}' not found",
        )

    for row in rows:
        if row.status == "active":
            return row

    if any(r.status == "revoked" for r in rows):
        raise AppError(
            status_code=409,
            code="KEY_REVOKED",
            message=f"Identity '{identity_ref}' has been revoked",
        )

    raise AppError(
        status_code=404,
        code="IDENTITY_NOT_FOUND",
        message=f"No active key bundle for identity '{identity_ref}'",
    )


def rotate_identity(
    db: Session,
    *,
    auth: AuthContext,
    identity_id: UUID,
    body: IdentityRotateRequest,
) -> Identity:
    """Rotate an active identity to key_epoch + 1 with optimistic version locking and PoP."""
    current = (
        db.query(Identity)
        .filter(Identity.tenant_id == auth.tenant_id, Identity.id == identity_id)
        .first()
    )
    if current is None:
        raise AppError(
            status_code=404,
            code="IDENTITY_NOT_FOUND",
            message=f"Identity {identity_id} not found",
        )
    if current.status == "revoked":
        raise AppError(
            status_code=409,
            code="KEY_REVOKED",
            message="Cannot rotate a revoked identity",
        )
    if current.status != "active" or body.expected_version != current.key_epoch:
        raise AppError(
            status_code=409,
            code="VERSION_CONFLICT",
            message=f"Expected epoch {body.expected_version}, current epoch is {current.key_epoch} ({current.status})",
        )

    new_fingerprint = validate_public_bundle(body.public_bundle, current.profile)
    if new_fingerprint == current.fingerprint:
        raise AppError(
            status_code=422,
            code="KEY_REUSE_FORBIDDEN",
            message="Rotated public bundle must differ from current active bundle",
        )
    verify_proof_of_possession(
        email=current.email,
        profile=current.profile,
        public_bundle=body.public_bundle,
        fingerprint=new_fingerprint,
        proof_of_possession=body.proof_of_possession,
    )

    current.status = "rotated"
    new_epoch = current.key_epoch + 1
    rotated = Identity(
        tenant_id=auth.tenant_id,
        email=current.email,
        profile=current.profile,
        fingerprint=new_fingerprint,
        public_bundle=body.public_bundle,
        key_epoch=new_epoch,
        status="active",
    )
    db.add(rotated)
    db.flush()

    db.add(
        AuditLog(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            action="key.rotated",
            resource=f"identity:{rotated.id}",
            outcome="success",
            correlation_id=auth.request_id,
            details={
                "previous_identity_id": str(current.id),
                "new_identity_id": str(rotated.id),
                "email": current.email,
                "key_epoch": new_epoch,
                "fingerprint": new_fingerprint,
            },
        )
    )
    emit_outbox_event(
        db,
        tenant_id=auth.tenant_id,
        event_type="key.rotated",
        aggregate_id=rotated.id,
        revision=new_epoch,
        actor_id=auth.actor_id,
        correlation_id=auth.request_id,
        payload={
            "identity_id": str(rotated.id),
            "previous_identity_id": str(current.id),
            "email": current.email,
            "profile": current.profile,
            "fingerprint": new_fingerprint,
            "key_epoch": new_epoch,
            "status": "active",
        },
    )
    db.commit()
    db.refresh(rotated)
    return rotated


def revoke_identity(
    db: Session,
    *,
    auth: AuthContext,
    identity_id: UUID,
    body: IdentityRevokeRequest,
) -> Identity:
    """Immediately revoke an identity key epoch and emit audit + outbox records."""
    current = (
        db.query(Identity)
        .filter(Identity.tenant_id == auth.tenant_id, Identity.id == identity_id)
        .first()
    )
    if current is None:
        raise AppError(
            status_code=404,
            code="IDENTITY_NOT_FOUND",
            message=f"Identity {identity_id} not found",
        )
    if current.status == "revoked":
        raise AppError(
            status_code=409,
            code="KEY_ALREADY_REVOKED",
            message=f"Identity {identity_id} is already revoked",
        )
    if body.expected_version != current.key_epoch:
        raise AppError(
            status_code=409,
            code="VERSION_CONFLICT",
            message=f"Expected epoch {body.expected_version}, current epoch is {current.key_epoch}",
        )
    if body.key_id not in {str(current.id), current.fingerprint}:
        raise AppError(
            status_code=409,
            code="KEY_ID_MISMATCH",
            message="Supplied key_id does not match target identity ID or fingerprint",
        )

    current.status = "revoked"
    current.revocation_reason = body.reason

    db.add(
        AuditLog(
            tenant_id=auth.tenant_id,
            actor_id=auth.actor_id,
            action="key.revoked",
            resource=f"identity:{current.id}",
            outcome="success",
            correlation_id=auth.request_id,
            details={
                "identity_id": str(current.id),
                "email": current.email,
                "key_epoch": current.key_epoch,
                "fingerprint": current.fingerprint,
                "reason": body.reason,
            },
        )
    )
    emit_outbox_event(
        db,
        tenant_id=auth.tenant_id,
        event_type="key.revoked",
        aggregate_id=current.id,
        revision=current.key_epoch + 1,
        actor_id=auth.actor_id,
        correlation_id=auth.request_id,
        payload={
            "identity_id": str(current.id),
            "email": current.email,
            "profile": current.profile,
            "fingerprint": current.fingerprint,
            "key_epoch": current.key_epoch,
            "status": "revoked",
            "reason": body.reason,
        },
    )
    db.commit()
    db.refresh(current)
    return current
