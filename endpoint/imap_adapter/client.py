"""Inbound IMAP adapter verifying & decrypting HYBRID_PQC_V1 envelopes locally (MAIL-02, S07, S08)."""

from __future__ import annotations

import base64
from email import message_from_bytes
from email.policy import default as default_email_policy
import hashlib
import imaplib
from typing import Any

from crypto_engine.envelope import extract_envelope_bytes_from_mime, verify_and_open
from crypto_engine.errors import CryptoEngineError
from crypto_engine.provider import CryptoProvider, HYBRID_PROFILE
from crypto_engine.replay_cache import ReplayCache
from key_management.directory_client import ControlPlaneClient
from key_management.keystore import LocalKeystore
from smtp_proxy.queue_store import MailQueueStore
from telemetry.client import TelemetryClient


class ImapMailAdapter:
    """Syncs Dovecot INBOX via imaplib, verifies signatures & decrypts locally (zero central plaintext)."""

    def __init__(
        self,
        *,
        provider: CryptoProvider,
        keystore: LocalKeystore,
        replay_cache: ReplayCache,
        control_plane: ControlPlaneClient,
        queue_store: MailQueueStore,
        telemetry: TelemetryClient,
        local_email: str,
        imap_host: str = "dovecot",
        imap_port: int = 143,
        imap_username: str | None = None,
        imap_password: str | None = None,
    ) -> None:
        self.provider = provider
        self.keystore = keystore
        self.replay_cache = replay_cache
        self.control_plane = control_plane
        self.queue_store = queue_store
        self.telemetry = telemetry
        self.local_email = local_email.strip().lower()
        self.imap_host = imap_host
        self.imap_port = imap_port
        self.imap_username = imap_username or self.local_email.split("@")[0]
        self.imap_password = imap_password or ""

    def process_raw_rfc822(self, *, uid: str, raw_bytes: bytes) -> dict[str, Any]:
        """Verify/decrypt a single raw RFC 822 message; fails closed on any tamper or replay."""
        raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        parsed = message_from_bytes(raw_bytes, policy=default_email_policy)
        msg_id = str(parsed.get("X-CipherIQ-Message-ID") or parsed.get("Message-ID") or uid)
        outer_from = str(parsed.get("From", "")).strip().lower()

        env_bytes = extract_envelope_bytes_from_mime(parsed)
        if env_bytes is None:
            # Ordinary non-PQC message: clearly label CLASSICAL_LEGACY, plain text only
            body_text = ""
            if parsed.is_multipart():
                for part in parsed.walk():
                    if not part.is_multipart() and part.get_content_type() == "text/plain":
                        body_text = str(part.get_content())
                        break
            else:
                body_text = str(parsed.get_content())

            self.queue_store.record_inbox(
                uid=uid,
                message_id=msg_id,
                sender_email=outer_from,
                recipient_email=self.local_email,
                verification_status="legacy",
                profile="CLASSICAL_LEGACY",
                subject=str(parsed.get("Subject", "")),
                body=body_text,
                attachments=[],
                tamper_reason=None,
                raw_sha256=raw_sha256,
            )
            return {"uid": uid, "verification_status": "legacy", "profile": "CLASSICAL_LEGACY"}

        # Protected PQC envelope: verify sender key, ML-DSA-65 signature, replay, and AES-GCM
        try:
            import json as _json

            peek = _json.loads(env_bytes.decode("utf-8"))
            sender_email = str(peek.get("sender_email", outer_from)).strip().lower()
            sender_bundle = self.control_plane.lookup_recipient(sender_email)
            rx_keys = self.keystore.get_decrypt_keys_by_epoch(self.local_email)
            opened = verify_and_open(
                provider=self.provider,
                envelope_bytes=env_bytes,
                expected_recipient_email=self.local_email,
                recipient_keys_by_epoch=rx_keys,
                sender_bundle_record=sender_bundle,
                replay_cache=self.replay_cache,
                enforce_replay=True,
            )
            att_list = [
                {
                    "filename": a.filename,
                    "content_type": a.content_type,
                    "size_bytes": len(a.data),
                    "content_b64": base64.b64encode(a.data).decode("ascii"),
                }
                for a in opened.attachments
            ]
            self.queue_store.record_inbox(
                uid=uid,
                message_id=opened.message_id,
                sender_email=opened.sender_email,
                recipient_email=opened.recipient_email,
                verification_status="verified",
                profile=opened.profile,
                subject=opened.subject,
                body=opened.body,
                attachments=att_list,
                tamper_reason=None,
                raw_sha256=raw_sha256,
            )
            self.telemetry.emit(
                dedup_id=f"ver-{uid}-{opened.message_id}",
                message_id=opened.message_id,
                profile=opened.profile,
                outcome="verified",
                policy_version=1,
            )
            return {"uid": uid, "verification_status": "verified", "message_id": opened.message_id}
        except CryptoEngineError as exc:
            reason = f"{exc.code}: {exc.message}"
            self.queue_store.record_inbox(
                uid=uid,
                message_id=msg_id,
                sender_email=outer_from,
                recipient_email=self.local_email,
                verification_status="failed",
                profile=HYBRID_PROFILE,
                subject="[Verification Failed — Quarantined]",
                body="",
                attachments=[],
                tamper_reason=reason,
                raw_sha256=raw_sha256,
            )
            self.telemetry.emit(
                dedup_id=f"failrx-{uid}-{raw_sha256[:12]}",
                message_id=msg_id,
                profile=HYBRID_PROFILE,
                outcome="failed",
                policy_version=1,
                reason=reason,
            )
            return {"uid": uid, "verification_status": "failed", "reason": reason}
        except Exception as exc:
            reason = f"INVALID_ENVELOPE: {exc}"
            self.queue_store.record_inbox(
                uid=uid,
                message_id=msg_id,
                sender_email=outer_from,
                recipient_email=self.local_email,
                verification_status="failed",
                profile=HYBRID_PROFILE,
                subject="[Verification Failed — Quarantined]",
                body="",
                attachments=[],
                tamper_reason=reason,
                raw_sha256=raw_sha256,
            )
            return {"uid": uid, "verification_status": "failed", "reason": reason}

    def sync_inbox(self) -> list[dict[str, Any]]:
        """Poll Dovecot INBOX via imaplib and process any unseen UIDs."""
        if not self.imap_password:
            return []
        processed: list[dict[str, Any]] = []
        with imaplib.IMAP4(self.imap_host, self.imap_port) as imap:
            imap.login(self.imap_username, self.imap_password)
            imap.select("INBOX")
            status, data = imap.uid("search", None, "ALL")
            if status != "OK" or not data or not data[0]:
                return []
            for raw_uid in data[0].split():
                uid = raw_uid.decode("ascii")
                if self.queue_store.has_inbox_uid(uid):
                    continue
                f_status, msg_data = imap.uid("fetch", raw_uid, "(RFC822)")
                if f_status != "OK" or not msg_data:
                    continue
                raw_bytes = None
                for part in msg_data:
                    if isinstance(part, tuple) and len(part) >= 2:
                        raw_bytes = part[1]
                        break
                if raw_bytes:
                    processed.append(self.process_raw_rfc822(uid=uid, raw_bytes=raw_bytes))
        return processed
