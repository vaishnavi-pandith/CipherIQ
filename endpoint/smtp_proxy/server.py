"""Outbound SMTP submission proxy & per-recipient HYBRID_PQC_V1 processor (MAIL-01, S07, S09, S11)."""

from __future__ import annotations

from collections.abc import Callable
from email import message_from_bytes
from email.policy import default as default_email_policy
from email.utils import getaddresses
import smtplib
from typing import Any
from uuid import uuid4

from aiosmtpd.controller import Controller

from crypto_engine.envelope import AttachmentData, protect_mime
from crypto_engine.errors import CryptoEngineError
from crypto_engine.provider import CryptoProvider, HYBRID_PROFILE
from key_management.directory_client import ControlPlaneClient
from key_management.keystore import LocalKeystore
from smtp_proxy.queue_store import MailQueueStore
from telemetry.client import TelemetryClient


class OutboundMailProcessor:
    """Enforces fail-closed PQC policy, strips BCC, wraps per-recipient, and relays ciphertext."""

    def __init__(
        self,
        *,
        provider: CryptoProvider,
        keystore: LocalKeystore,
        control_plane: ControlPlaneClient,
        queue_store: MailQueueStore,
        telemetry: TelemetryClient,
        upstream_smtp_host: str = "postfix",
        upstream_smtp_port: int = 25,
        smtp_sender: Callable[[str, str, bytes], None] | None = None,
    ) -> None:
        self.provider = provider
        self.keystore = keystore
        self.control_plane = control_plane
        self.queue_store = queue_store
        self.telemetry = telemetry
        self.upstream_smtp_host = upstream_smtp_host
        self.upstream_smtp_port = upstream_smtp_port
        self._smtp_sender = smtp_sender or self._default_smtp_send

    def _default_smtp_send(self, sender: str, recipient: str, raw_mime: bytes) -> None:
        with smtplib.SMTP(self.upstream_smtp_host, self.upstream_smtp_port, timeout=10) as client:
            client.ehlo()
            try:
                if client.has_extn("STARTTLS"):
                    client.starttls()
                    client.ehlo()
            except smtplib.SMTPException:
                # Lab relay may use plain internal docker network without TLS
                pass
            client.sendmail(sender, [recipient], raw_mime)

    def send_message(
        self,
        *,
        sender_email: str,
        to_list: list[str],
        cc_list: list[str] | None = None,
        bcc_list: list[str] | None = None,
        subject: str,
        body: str,
        attachments: list[AttachmentData] | None = None,
    ) -> dict[str, Any]:
        norm_tx = sender_email.strip().lower()
        clean_to = [a.strip().lower() for a in to_list if a.strip()]
        clean_cc = [a.strip().lower() for a in (cc_list or []) if a.strip()]
        clean_bcc = [a.strip().lower() for a in (bcc_list or []) if a.strip()]

        # Deduplicate while recording delivery role (BCC never revealed in inner MIME!)
        recipients: dict[str, str] = {}
        for r in clean_to:
            recipients.setdefault(r, "to")
        for r in clean_cc:
            recipients.setdefault(r, "cc")
        for r in clean_bcc:
            recipients.setdefault(r, "bcc")

        sender_state = self.keystore.get_identity(norm_tx)
        if sender_state is None:
            raise CryptoEngineError(f"Sender {norm_tx} has no enrolled local identity", code="KEY_UNAVAILABLE")
        sender_priv = self.keystore.get_active_private_keys(norm_tx)

        required_profile, policy_version, _allow_legacy = self.control_plane.evaluate_outbound_policy()
        batch_id = str(uuid4())
        results: list[dict[str, Any]] = []

        for rx_email, role in recipients.items():
            msg_id = f"{batch_id}-{rx_email}"
            if required_profile == "DENY":
                reason = "EXPLICIT_POLICY_DENY"
                self.queue_store.record_outbound(
                    message_id=msg_id,
                    sender_email=norm_tx,
                    recipient_email=rx_email,
                    delivery_role=role,
                    profile=HYBRID_PROFILE,
                    status="held",
                    reason=reason,
                )
                self.telemetry.emit(
                    dedup_id=f"hold-{msg_id}",
                    message_id=msg_id,
                    profile=HYBRID_PROFILE,
                    outcome="held",
                    policy_version=policy_version,
                    reason=reason,
                )
                results.append({"recipient": rx_email, "role": role, "status": "held", "reason": reason})
                continue

            try:
                rx_bundle_rec = self.control_plane.lookup_recipient(rx_email)
            except CryptoEngineError as exc:
                reason = f"{exc.code}: {exc.message}"
                self.queue_store.record_outbound(
                    message_id=msg_id,
                    sender_email=norm_tx,
                    recipient_email=rx_email,
                    delivery_role=role,
                    profile=HYBRID_PROFILE,
                    status="held",
                    reason=reason,
                )
                self.telemetry.emit(
                    dedup_id=f"hold-{msg_id}",
                    message_id=msg_id,
                    profile=HYBRID_PROFILE,
                    outcome="held",
                    policy_version=policy_version,
                    reason=reason,
                )
                results.append({"recipient": rx_email, "role": role, "status": "held", "reason": reason})
                continue

            protected = protect_mime(
                provider=self.provider,
                sender_email=norm_tx,
                sender_key_id=sender_state.directory_id or sender_state.fingerprint,
                sender_key_epoch=sender_state.active_epoch,
                sender_ml_dsa_sk_b64=sender_priv["ml_dsa_65_sk"],
                recipient_email=rx_email,
                recipient_key_id=str(rx_bundle_rec.get("id", rx_bundle_rec.get("fingerprint", ""))),
                recipient_key_epoch=int(rx_bundle_rec.get("key_epoch", 1)),
                recipient_public_bundle=dict(rx_bundle_rec["public_bundle"]),
                to_list=clean_to,
                cc_list=clean_cc,
                subject=subject,
                body=body,
                attachments=attachments,
                message_id=msg_id,
            )

            wire_bytes = protected.mime_message.as_bytes()
            wire_preview = wire_bytes[:420].decode("utf-8", errors="replace")
            try:
                self._smtp_sender(norm_tx, rx_email, wire_bytes)
                status = "submitted"
                reason = None
            except Exception as exc:
                status = "failed"
                reason = f"SMTP_RELAY_ERROR: {exc}"

            self.queue_store.record_outbound(
                message_id=msg_id,
                sender_email=norm_tx,
                recipient_email=rx_email,
                delivery_role=role,
                profile=HYBRID_PROFILE,
                status=status,
                reason=reason,
                envelope_sha256=protected.envelope_sha256,
                wire_preview=wire_preview,
            )
            self.telemetry.emit(
                dedup_id=f"{'prot' if status == 'submitted' else 'fail'}-{msg_id}",
                message_id=msg_id,
                profile=HYBRID_PROFILE,
                outcome="protected" if status == "submitted" else "failed",
                policy_version=policy_version,
                reason=reason,
            )
            results.append(
                {
                    "recipient": rx_email,
                    "role": role,
                    "status": status,
                    "message_id": msg_id,
                    "envelope_sha256": protected.envelope_sha256,
                    "reason": reason,
                }
            )

        return {"batch_id": batch_id, "deliveries": results}

    def process_raw_smtp(self, *, mail_from: str, rcpt_tos: list[str], raw_data: bytes) -> dict[str, Any]:
        """Accept raw RFC 822 MIME submitted to aiosmtpd and process through PQC outbound flow."""
        parsed = message_from_bytes(raw_data, policy=default_email_policy)
        subject = str(parsed.get("Subject", ""))
        to_hdr = [addr for _name, addr in getaddresses(parsed.get_all("To", [])) if addr]
        cc_hdr = [addr for _name, addr in getaddresses(parsed.get_all("Cc", [])) if addr]
        visible_set = {a.strip().lower() for a in (to_hdr + cc_hdr)}
        bcc_list = [r.strip().lower() for r in rcpt_tos if r.strip().lower() not in visible_set]

        body_parts: list[str] = []
        attachments: list[AttachmentData] = []
        if parsed.is_multipart():
            for part in parsed.walk():
                if part.is_multipart():
                    continue
                if part.get_content_disposition() == "attachment" or part.get_filename():
                    attachments.append(
                        AttachmentData(
                            filename=part.get_filename() or "attachment.bin",
                            content_type=part.get_content_type(),
                            data=part.get_payload(decode=True) or b"",
                        )
                    )
                elif part.get_content_type() == "text/plain" and not body_parts:
                    body_parts.append(str(part.get_content()))
        else:
            body_parts.append(str(parsed.get_content()))

        return self.send_message(
            sender_email=mail_from,
            to_list=to_hdr or rcpt_tos,
            cc_list=cc_hdr,
            bcc_list=bcc_list,
            subject=subject,
            body="\n".join(body_parts),
            attachments=attachments,
        )


class _SmtpHandler:
    def __init__(self, processor: OutboundMailProcessor) -> None:
        self.processor = processor

    async def handle_DATA(self, _server: Any, _session: Any, envelope: Any) -> str:
        res = self.processor.process_raw_smtp(
            mail_from=str(envelope.mail_from),
            rcpt_tos=[str(r) for r in envelope.rcpt_tos],
            raw_data=bytes(envelope.content),
        )
        statuses = {d["status"] for d in res["deliveries"]}
        if statuses == {"held"}:
            return "450 4.7.1 Held by CipherIQ PQC policy (recipient key unavailable or revoked)"
        return "250 2.0.0 Protected by HYBRID_PQC_V1 and queued"


class LocalSmtpProxy:
    """Loopback aiosmtpd listener forwarding outbound mail through OutboundMailProcessor."""

    def __init__(self, processor: OutboundMailProcessor, *, hostname: str = "127.0.0.1", port: int = 1025) -> None:
        self.controller = Controller(_SmtpHandler(processor), hostname=hostname, port=port)

    def start(self) -> None:
        self.controller.start()

    def stop(self) -> None:
        self.controller.stop()
