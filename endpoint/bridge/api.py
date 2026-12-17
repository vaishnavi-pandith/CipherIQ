"""Loopback HTTP bridge for React /mail UI (127.0.0.1:8101 Alice / 8102 Bob)."""

from __future__ import annotations

import base64
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass
import hmac
import os
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from bridge.v1_compat import create_v1_router
from crypto_engine.envelope import AttachmentData, protect_mime
from crypto_engine.provider import CryptoProvider, HYBRID_PROFILE, LibOqsProvider
from crypto_engine.replay_cache import ReplayCache
from imap_adapter.client import ImapMailAdapter
from key_management.directory_client import ControlPlaneClient
from key_management.keystore import LocalKeystore
from smtp_proxy.queue_store import MailQueueStore
from smtp_proxy.server import LocalSmtpProxy, OutboundMailProcessor
from telemetry.client import TelemetryClient


class AttachmentInput(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    content_type: str = Field(default="application/octet-stream", max_length=128)
    content_b64: str = Field(min_length=1)


class SendMailRequest(BaseModel):
    to: list[str] = Field(min_length=1)
    cc: list[str] = Field(default_factory=list)
    bcc: list[str] = Field(default_factory=list)
    subject: str = Field(default="", max_length=500)
    body: str = Field(default="")
    attachments: list[AttachmentInput] = Field(default_factory=list)


class SimulateTamperRequest(BaseModel):
    sender_email: str = Field(default="alice@cipheriq.test")
    subject: str = Field(default="Tampered Delivery Test (S08)")
    body: str = Field(default="Top secret payload that MUST NOT be released when tampered.")


@dataclass
class EndpointRuntime:
    email: str
    endpoint_id: str
    bridge_token: str
    provider: CryptoProvider
    keystore: LocalKeystore
    replay_cache: ReplayCache
    queue_store: MailQueueStore
    control_plane: ControlPlaneClient
    telemetry: TelemetryClient
    outbound: OutboundMailProcessor
    inbound: ImapMailAdapter
    smtp_proxy: LocalSmtpProxy | None = None


def build_runtime_from_env() -> EndpointRuntime:
    data_dir = Path(os.getenv("ENDPOINT_DATA_DIR", "./data/endpoint"))
    data_dir.mkdir(parents=True, exist_ok=True)
    email = os.getenv("ENDPOINT_EMAIL", "alice@cipheriq.test").strip().lower()
    endpoint_id = os.getenv("ENDPOINT_ID", f"endpoint-{email.split('@')[0]}")
    passphrase = os.getenv("ENDPOINT_KEYSTORE_PASSPHRASE", "cipheriq-lab-keystore-pass")
    bridge_token = os.getenv("ENDPOINT_BRIDGE_TOKEN", "cipheriq-local-bridge-token")

    provider = LibOqsProvider()
    keystore = LocalKeystore(data_dir / "keystore.enc.json", passphrase=passphrase)
    replay_cache = ReplayCache(data_dir / "replay.db")
    queue_store = MailQueueStore(data_dir / "mail_queue.db")

    control_plane = ControlPlaneClient(
        base_url=os.getenv("CONTROL_PLANE_URL", "http://127.0.0.1:8000"),
        tenant_slug=os.getenv("TENANT_SLUG", "tenant-a"),
        endpoint_id=endpoint_id,
        auth_secret_key=os.getenv(
            "AUTH_SECRET_KEY", "cipheriq-local-dev-secret-key-change-before-prod-32b"
        ),
        lab_mode=os.getenv("LAB_MODE", "true").lower() == "true",
        static_jwt=os.getenv("ENDPOINT_JWT"),
    )
    telemetry = TelemetryClient(control_plane=control_plane, endpoint_id=endpoint_id)

    outbound = OutboundMailProcessor(
        provider=provider,
        keystore=keystore,
        control_plane=control_plane,
        queue_store=queue_store,
        telemetry=telemetry,
        upstream_smtp_host=os.getenv("UPSTREAM_SMTP_HOST", "postfix"),
        upstream_smtp_port=int(os.getenv("UPSTREAM_SMTP_PORT", "25")),
    )
    inbound = ImapMailAdapter(
        provider=provider,
        keystore=keystore,
        replay_cache=replay_cache,
        control_plane=control_plane,
        queue_store=queue_store,
        telemetry=telemetry,
        local_email=email,
        imap_host=os.getenv("UPSTREAM_IMAP_HOST", "dovecot"),
        imap_port=int(os.getenv("UPSTREAM_IMAP_PORT", "143")),
        imap_username=os.getenv("UPSTREAM_IMAP_USER", email.split("@")[0]),
        imap_password=os.getenv("UPSTREAM_IMAP_PASSWORD", ""),
    )

    smtp_proxy: LocalSmtpProxy | None = None
    if os.getenv("ENABLE_SMTP_PROXY", "false").lower() == "true":
        smtp_proxy = LocalSmtpProxy(
            outbound,
            hostname=os.getenv("SMTP_PROXY_HOST", "127.0.0.1"),
            port=int(os.getenv("SMTP_PROXY_PORT", "1025")),
        )

    return EndpointRuntime(
        email=email,
        endpoint_id=endpoint_id,
        bridge_token=bridge_token,
        provider=provider,
        keystore=keystore,
        replay_cache=replay_cache,
        queue_store=queue_store,
        control_plane=control_plane,
        telemetry=telemetry,
        outbound=outbound,
        inbound=inbound,
        smtp_proxy=smtp_proxy,
    )


def _enroll_local_identity(rt: EndpointRuntime) -> dict[str, Any]:
    state = rt.keystore.ensure_identity(provider=rt.provider, email=rt.email, profile=HYBRID_PROFILE)
    priv = rt.keystore.get_active_private_keys(rt.email)
    record = rt.control_plane.enroll_identity(
        provider=rt.provider,
        email=rt.email,
        profile=state.profile,
        public_bundle=state.public_bundle,
        ed25519_sk_b64=priv["ed25519_sk"],
    )
    updated = rt.keystore.update_directory_metadata(
        email=rt.email,
        directory_id=str(record["id"]),
        key_epoch=int(record["key_epoch"]),
    )
    return {
        "email": updated.email,
        "profile": updated.profile,
        "fingerprint": updated.fingerprint,
        "key_epoch": updated.active_epoch,
        "directory_id": updated.directory_id,
        "enrolled": True,
    }


def create_bridge_app(runtime: EndpointRuntime | None = None) -> FastAPI:
    rt = runtime or build_runtime_from_env()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
        rt.keystore.ensure_identity(provider=rt.provider, email=rt.email, profile=HYBRID_PROFILE)
        if os.getenv("AUTO_ENROLL", "false").lower() == "true":
            try:
                _enroll_local_identity(rt)
            except Exception:
                # Non-fatal on startup; /identity/enroll can retry once backend is ready
                pass
        if rt.smtp_proxy is not None:
            rt.smtp_proxy.start()
        try:
            yield
        finally:
            if rt.smtp_proxy is not None:
                rt.smtp_proxy.stop()

    app = FastAPI(
        title=f"CipherIQ Endpoint Bridge ({rt.endpoint_id})",
        version="0.1.0",
        lifespan=lifespan,
    )
    cors_origins = [
        o.strip()
        for o in os.getenv(
            "BRIDGE_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
        if o.strip()
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=[
            "Content-Type",
            "X-Endpoint-Token",
            "X-CipherIQ-Bridge-Session",
            "Idempotency-Key",
        ],
    )

    def require_bridge_token(
        x_endpoint_token: str | None = Header(default=None, alias="X-Endpoint-Token"),
    ) -> None:
        if not x_endpoint_token or not hmac.compare_digest(x_endpoint_token, rt.bridge_token):
            raise HTTPException(status_code=401, detail="Invalid or missing X-Endpoint-Token")

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "endpoint_id": rt.endpoint_id,
            "email": rt.email,
            "capabilities": rt.provider.capabilities(),
        }

    @app.get("/identity", dependencies=[Depends(require_bridge_token)])
    def get_identity() -> dict[str, Any]:
        state = rt.keystore.ensure_identity(
            provider=rt.provider, email=rt.email, profile=HYBRID_PROFILE
        )
        return {
            "email": state.email,
            "endpoint_id": rt.endpoint_id,
            "profile": state.profile,
            "fingerprint": state.fingerprint,
            "key_epoch": state.active_epoch,
            "directory_id": state.directory_id,
            "enrolled": state.directory_id is not None,
            "public_bundle": state.public_bundle,
        }

    @app.post("/identity/enroll", dependencies=[Depends(require_bridge_token)])
    def enroll_identity() -> dict[str, Any]:
        try:
            return _enroll_local_identity(rt)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    @app.post("/identity/rotate", dependencies=[Depends(require_bridge_token)])
    def rotate_identity() -> dict[str, Any]:
        state = rt.keystore.get_identity(rt.email)
        if state is None or not state.directory_id:
            raise HTTPException(status_code=400, detail="Identity must be enrolled before rotation")
        next_epoch = state.active_epoch + 1
        new_mat = rt.provider.generate_identity(
            email=rt.email, key_epoch=next_epoch, profile=state.profile
        )
        rec = rt.control_plane.rotate_identity(
            provider=rt.provider,
            identity_id=state.directory_id,
            email=rt.email,
            profile=state.profile,
            new_public_bundle=new_mat.public_bundle,
            new_ed25519_sk_b64=new_mat.private_keys["ed25519_sk"],
            expected_version=state.active_epoch,
        )
        saved = rt.keystore.save_new_epoch(material=new_mat, directory_id=str(rec["id"]))
        return {
            "email": saved.email,
            "profile": saved.profile,
            "fingerprint": saved.fingerprint,
            "key_epoch": saved.active_epoch,
            "directory_id": saved.directory_id,
        }

    @app.post("/mail/send", dependencies=[Depends(require_bridge_token)])
    def send_mail(body: SendMailRequest) -> dict[str, Any]:
        attachments: list[AttachmentData] = []
        for att in body.attachments:
            try:
                raw_att = base64.b64decode(att.content_b64, validate=True)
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
        return rt.outbound.send_message(
            sender_email=rt.email,
            to_list=body.to,
            cc_list=body.cc,
            bcc_list=body.bcc,
            subject=body.subject,
            body=body.body,
            attachments=attachments,
        )

    @app.get("/mail/outbox", dependencies=[Depends(require_bridge_token)])
    def list_outbox() -> dict[str, Any]:
        return {"items": rt.queue_store.list_outbound()}

    @app.get("/mail/inbox", dependencies=[Depends(require_bridge_token)])
    def list_inbox(sync: bool = True) -> dict[str, Any]:
        if sync:
            try:
                rt.inbound.sync_inbox()
            except Exception:
                pass
        return {"items": rt.queue_store.list_inbox()}

    @app.post("/mail/simulate-tamper", dependencies=[Depends(require_bridge_token)])
    def simulate_tamper(body: SimulateTamperRequest) -> dict[str, Any]:
        """Lab S08 demo trigger: encrypt valid envelope, flip 1 ciphertext byte, verify fail-closed."""
        sender_norm = body.sender_email.strip().lower()
        sender_rec = rt.control_plane.lookup_recipient(sender_norm)
        rx_rec = rt.control_plane.lookup_recipient(rt.email)

        # Build a genuine envelope signed with a local/ephemeral sender key or local identity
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
            subject=body.subject,
            body=body.body,
        )
        import json as _json

        tampered_obj = _json.loads(protected.envelope_json.decode("utf-8"))
        ct_raw = bytearray(base64.b64decode(tampered_obj["ciphertext"]))
        ct_raw[0] ^= 0xFF
        tampered_obj["ciphertext"] = base64.b64encode(bytes(ct_raw)).decode("ascii")
        tampered_mime = protected.mime_message
        tampered_mime.set_content(
            _json.dumps(tampered_obj, sort_keys=True).encode("utf-8"),
            maintype="application",
            subtype="x-cipheriq-envelope",
            cte="base64",
        )
        uid = f"tamper-{uuid4()}"
        result = rt.inbound.process_raw_rfc822(uid=uid, raw_bytes=tampered_mime.as_bytes())
        return result

    app.include_router(create_v1_router(rt))
    return app


app = create_bridge_app()
