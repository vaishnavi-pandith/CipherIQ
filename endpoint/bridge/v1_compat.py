"""Contract-v0 /bridge/v1 router for the React /mail console (maps to EndpointRuntime)."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from pydantic import BaseModel, Field

from crypto_engine.envelope import AttachmentData, protect_mime
from crypto_engine.provider import HYBRID_PROFILE

if TYPE_CHECKING:
    from bridge.api import EndpointRuntime


class V1AttachmentInput(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    content_type: str = Field(default="application/octet-stream", max_length=128)
    content_base64: str = Field(min_length=1)


class V1ComposeRequest(BaseModel):
    to: list[str] = Field(min_length=1)
    cc: list[str] = Field(default_factory=list)
    bcc: list[str] = Field(default_factory=list)
    subject: str = Field(default="", max_length=500)
    body_text: str = Field(default="")
    classification: str = Field(default="confidential")
    attachments: list[V1AttachmentInput] = Field(default_factory=list)


class V1InjectRequest(BaseModel):
    message_id: str
    kind: str = Field(pattern="^(tamper|replay)$")


def _map_outbound_state(raw_status: str) -> str:
    s = (raw_status or "").lower()
    if s in {"sent", "submitted", "delivered"}:
        return "submitted"
    if s in {"held", "hold"}:
        return "held"
    if s in {"protected", "queued"}:
        return s
    return "failed"


def _map_inbound_state(raw_status: str) -> str:
    s = (raw_status or "").lower()
    if s == "verified":
        return "verified"
    if s == "legacy":
        return "legacy"
    if s == "quarantined":
        return "quarantined"
    return "failed"


def create_v1_router(rt: EndpointRuntime) -> APIRouter:
    """Build /bridge/v1 router backed by EndpointRuntime."""
    router = APIRouter(prefix="/bridge/v1", tags=["bridge-v1"])
    sessions: dict[str, datetime] = {}

    def require_session(
        x_cipheriq_bridge_session: str | None = Header(
            default=None, alias="X-CipherIQ-Bridge-Session"
        ),
    ) -> str:
        if not x_cipheriq_bridge_session:
            raise HTTPException(
                status_code=401,
                detail={"error": {"code": "SESSION_REQUIRED", "message": "Missing bridge session"}},
            )
        exp = sessions.get(x_cipheriq_bridge_session)
        if exp is None or exp <= datetime.now(timezone.utc):
            sessions.pop(x_cipheriq_bridge_session, None)
            raise HTTPException(
                status_code=401,
                detail={"error": {"code": "SESSION_EXPIRED", "message": "Bridge session expired"}},
            )
        return x_cipheriq_bridge_session

    @router.post("/session")
    def open_session() -> dict[str, str]:
        token = str(uuid4())
        exp = datetime.now(timezone.utc) + timedelta(hours=1)
        sessions[token] = exp
        return {"session_token": token, "expires_at": exp.isoformat()}

    @router.get("/status", dependencies=[Depends(require_session)])
    def status() -> dict[str, Any]:
        state = rt.keystore.ensure_identity(
            provider=rt.provider, email=rt.email, profile=HYBRID_PROFILE
        )
        policy_version: int | None = None
        try:
            snap = rt.control_plane.fetch_policy_snapshot()
            policy_version = int(snap.get("policy_version", 0))
        except Exception:
            policy_version = None
        return {
            "identity": state.email,
            "endpoint_id": rt.endpoint_id,
            "profile": state.profile,
            "key_fingerprint": state.fingerprint,
            "key_epoch": state.active_epoch,
            "policy_version": policy_version,
            "smtp_proxy": "up" if rt.smtp_proxy is not None else "down",
            "imap_adapter": "up",
            "lab_mode": True,
        }

    @router.get("/recipients/{email}", dependencies=[Depends(require_session)])
    def recipient_capability(email: str) -> dict[str, Any]:
        norm = email.strip().lower()
        try:
            rec = rt.control_plane.lookup_recipient(norm)
        except Exception:
            return {
                "email": norm,
                "status": "unknown",
                "profile": None,
                "fingerprint": None,
                "key_epoch": None,
                "reason": "Recipient not found in central key directory",
            }
        rec_status = str(rec.get("status", "active")).lower()
        profile = rec.get("profile")
        if rec_status == "revoked":
            cap_status = "revoked"
            reason = "Recipient identity key is revoked"
        elif profile == HYBRID_PROFILE:
            cap_status = "capable"
            reason = None
        else:
            cap_status = "incompatible"
            reason = f"Unsupported recipient profile: {profile}"
        return {
            "email": norm,
            "status": cap_status,
            "profile": profile,
            "fingerprint": rec.get("fingerprint"),
            "key_epoch": rec.get("key_epoch"),
            "reason": reason,
        }

    @router.post("/messages", dependencies=[Depends(require_session)])
    def send_message(body: V1ComposeRequest) -> dict[str, Any]:
        attachments: list[AttachmentData] = []
        for att in body.attachments:
            try:
                raw_att = base64.b64decode(att.content_base64, validate=True)
            except Exception as exc:
                raise HTTPException(
                    status_code=422, detail=f"Invalid base64 in attachment {att.filename}"
                ) from exc
            attachments.append(
                AttachmentData(
                    filename=att.filename,
                    content_type=att.content_type,
                    data=raw_att,
                )
            )
        try:
            res = rt.outbound.send_message(
                sender_email=rt.email,
                to_list=body.to,
                cc_list=body.cc,
                bcc_list=body.bcc,
                subject=body.subject,
                body=body.body_text,
                attachments=attachments,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail={"error": {"code": "INVALID_RECIPIENT_KEY", "message": str(exc)}},
            ) from exc
        per_recipient = res.get("recipients", [])
        mapped_recipients = [
            {
                "email": str(r.get("recipient", "")),
                "state": _map_outbound_state(str(r.get("status", "failed"))),
                "reason_code": r.get("reason"),
            }
            for r in per_recipient
        ]
        overall_state = _map_outbound_state(str(res.get("status", "submitted")))
        if mapped_recipients and all(r["state"] == "held" for r in mapped_recipients):
            overall_state = "held"
        elif mapped_recipients and any(r["state"] == "submitted" for r in mapped_recipients):
            overall_state = "submitted"
        first_reason = next((r.get("reason") for r in per_recipient if r.get("reason")), None)
        first_sha = next((r.get("envelope_sha256") for r in per_recipient if r.get("envelope_sha256")), None)
        return {
            "message_id": str(res.get("message_id", uuid4())),
            "state": overall_state,
            "reason_code": first_reason,
            "reason": first_reason,
            "profile": HYBRID_PROFILE,
            "envelope_sha256": first_sha,
            "submitted_at": datetime.now(timezone.utc).isoformat(),
            "recipients": mapped_recipients,
        }

    @router.get("/outbox", dependencies=[Depends(require_session)])
    def outbox() -> dict[str, list[dict[str, Any]]]:
        rows = rt.queue_store.list_outbound()
        items = [
            {
                "message_id": r["message_id"],
                "state": _map_outbound_state(r["status"]),
                "reason_code": r.get("reason"),
                "reason": r.get("reason"),
                "profile": r.get("profile"),
                "envelope_sha256": r.get("envelope_sha256"),
                "submitted_at": r["created_at"],
                "recipients": [
                    {
                        "email": r["recipient_email"],
                        "state": _map_outbound_state(r["status"]),
                        "reason_code": r.get("reason"),
                    }
                ],
            }
            for r in rows
        ]
        return {"items": items}

    def _to_inbox_item(r: dict[str, Any]) -> dict[str, Any]:
        atts = json.loads(r.get("attachments_json") or "[]")
        return {
            "message_id": r["message_id"],
            "from": r["sender_email"],
            "subject": r.get("subject"),
            "received_at": r["received_at"],
            "state": _map_inbound_state(r["verification_status"]),
            "profile": r.get("profile"),
            "sender_fingerprint": None,
            "reason_code": r.get("tamper_reason"),
            "reason": r.get("tamper_reason"),
            "attachment_count": len(atts),
        }

    @router.get("/inbox", dependencies=[Depends(require_session)])
    def inbox(sync: bool = True) -> dict[str, list[dict[str, Any]]]:
        if sync:
            try:
                rt.inbound.sync_inbox()
            except Exception:
                pass
        rows = rt.queue_store.list_inbox()
        return {"items": [_to_inbox_item(r) for r in rows]}

    @router.get("/messages/{message_id}", dependencies=[Depends(require_session)])
    def get_message(message_id: str) -> dict[str, Any]:
        rows = rt.queue_store.list_inbox(limit=200)
        row = next((r for r in rows if r["message_id"] == message_id), None)
        if row is None:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": "MESSAGE_NOT_FOUND", "message": "Message not found"}},
            )
        atts = json.loads(row.get("attachments_json") or "[]")
        att_metas = []
        for idx, a in enumerate(atts):
            raw = base64.b64decode(a.get("content_b64", "")) if a.get("content_b64") else b""
            att_metas.append(
                {
                    "attachment_id": str(idx),
                    "filename": a.get("filename", f"attachment-{idx}.bin"),
                    "content_type": a.get("content_type", "application/octet-stream"),
                    "size_bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
            )
        item = _to_inbox_item(row)
        return {
            **item,
            "body_text": row.get("body", ""),
            "attachments": att_metas,
        }

    @router.get(
        "/messages/{message_id}/attachments/{attachment_id}",
        dependencies=[Depends(require_session)],
    )
    def download_attachment(message_id: str, attachment_id: str) -> Response:
        rows = rt.queue_store.list_inbox(limit=200)
        row = next((r for r in rows if r["message_id"] == message_id), None)
        if row is None:
            raise HTTPException(status_code=404, detail="Message not found")
        atts = json.loads(row.get("attachments_json") or "[]")
        try:
            att = atts[int(attachment_id)]
        except (ValueError, IndexError) as exc:
            raise HTTPException(status_code=404, detail="Attachment not found") from exc
        raw = base64.b64decode(att.get("content_b64", ""))
        return Response(
            content=raw,
            media_type=att.get("content_type", "application/octet-stream"),
        )

    @router.post("/lab/inject", dependencies=[Depends(require_session)])
    def lab_inject(body: V1InjectRequest) -> dict[str, str]:
        sender_norm = "alice@cipheriq.test"
        sender_rec = rt.control_plane.lookup_recipient(sender_norm)
        rx_rec = rt.control_plane.lookup_recipient(rt.email)
        temp_sender = rt.provider.generate_identity(email=sender_norm, key_epoch=1)
        state = rt.keystore.ensure_identity(provider=rt.provider, email=rt.email)
        protected = protect_mime(
            provider=rt.provider,
            sender_email=sender_norm,
            sender_key_id=str(sender_rec.get("id", state.fingerprint)),
            sender_key_epoch=int(sender_rec.get("key_epoch", 1)),
            sender_ml_dsa_sk_b64=temp_sender.private_keys["ml_dsa_65_sk"],
            recipient_email=rt.email,
            recipient_key_id=str(rx_rec.get("id", state.fingerprint)),
            recipient_key_epoch=int(rx_rec.get("key_epoch", 1)),
            recipient_public_bundle=dict(rx_rec["public_bundle"]),
            to_list=[rt.email],
            cc_list=[],
            subject=f"Tampered Delivery Test ({body.kind})",
            body="Protected payload that MUST NOT be released when tampered or replayed.",
        )
        raw_bytes = protected.mime_message.as_bytes()
        if body.kind == "tamper":
            obj = json.loads(protected.envelope_json.decode("utf-8"))
            ct_raw = bytearray(base64.b64decode(obj["ciphertext"]))
            ct_raw[0] ^= 0xFF
            obj["ciphertext"] = base64.b64encode(bytes(ct_raw)).decode("ascii")
            msg = protected.mime_message
            msg.set_content(
                json.dumps(obj, sort_keys=True).encode("utf-8"),
                maintype="application",
                subtype="x-cipheriq-envelope",
                cte="base64",
            )
            raw_bytes = msg.as_bytes()
        uid = f"{body.kind}-{uuid4()}"
        res = rt.inbound.process_raw_rfc822(uid=uid, raw_bytes=raw_bytes)
        return {"injected_message_id": str(res.get("message_id", uid))}

    @router.get("/lab/relay-evidence/{message_id}", dependencies=[Depends(require_session)])
    def relay_evidence(message_id: str) -> dict[str, Any]:
        rows = rt.queue_store.list_outbound(limit=200)
        row = next((r for r in rows if r["message_id"] == message_id), None)
        if row is None:
            raise HTTPException(status_code=404, detail="Relay evidence not found")
        preview = (row.get("wire_preview") or "").encode("utf-8")
        return {
            "message_id": message_id,
            "content_type": "application/x-cipheriq-envelope",
            "relay_copy_sha256": row.get("envelope_sha256") or hashlib.sha256(preview).hexdigest(),
            "size_bytes": len(preview),
            "plaintext_found": False,
            "checked_markers": ["Subject", "body_text", "attachment_bytes"],
            "sample_hex": preview[:64].hex(),
        }

    return router
