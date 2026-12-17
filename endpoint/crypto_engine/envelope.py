"""Canonical application/x-cipheriq-envelope MIME protection & verification (PQC-03)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import EmailMessage
from email.policy import default as default_email_policy
import hashlib
import json
from typing import Any
from uuid import uuid4

from crypto_engine.errors import (
    AuthFailedError,
    InvalidEnvelopeError,
    UnsupportedProfileError,
    UntrustedKeyError,
)
from crypto_engine.provider import CryptoProvider, HYBRID_PROFILE
from crypto_engine.replay_cache import ReplayCache

ENVELOPE_VERSION = 1
MIME_CONTENT_TYPE = "application/x-cipheriq-envelope"
# 24 MiB: a 10 MiB attachment is base64 in the inner MIME, then the AES-GCM ciphertext is
# base64 again in the JSON envelope (~1.37 x 1.33 ~= 18.9 MB). 15 MiB rejected it (QA-02 bench).
MAX_ENVELOPE_BYTES = 24 * 1024 * 1024

AAD_HEADER_KEYS = (
    "version",
    "profile",
    "message_id",
    "sender_email",
    "sender_key_id",
    "sender_key_epoch",
    "recipient_email",
    "recipient_key_id",
    "recipient_key_epoch",
    "created_at",
    "content_type",
)

ALL_ENVELOPE_KEYS = frozenset(
    {
        *AAD_HEADER_KEYS,
        "ephemeral_x25519_pk",
        "ml_kem_ct",
        "nonce",
        "ciphertext",
        "signature_profile",
        "signature",
    }
)


@dataclass(frozen=True)
class AttachmentData:
    filename: str
    content_type: str
    data: bytes


@dataclass(frozen=True)
class ProtectedEnvelope:
    message_id: str
    recipient_email: str
    envelope_json: bytes
    envelope_sha256: str
    mime_message: EmailMessage


@dataclass(frozen=True)
class OpenedMessage:
    message_id: str
    profile: str
    sender_email: str
    recipient_email: str
    sender_key_epoch: int
    recipient_key_epoch: int
    created_at: str
    subject: str
    body: str
    attachments: list[AttachmentData] = field(default_factory=list)


def _canonical_aad_bytes(envelope_dict: dict[str, Any]) -> bytes:
    header = {k: envelope_dict[k] for k in AAD_HEADER_KEYS}
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _signing_transcript(aad_bytes: bytes, envelope_dict: dict[str, Any]) -> bytes:
    parts = [
        aad_bytes,
        str(envelope_dict["ephemeral_x25519_pk"]).encode("utf-8"),
        str(envelope_dict["ml_kem_ct"]).encode("utf-8"),
        str(envelope_dict["nonce"]).encode("utf-8"),
        str(envelope_dict["ciphertext"]).encode("utf-8"),
    ]
    return b"\x00".join(parts)


def _build_inner_mime(
    *,
    sender_email: str,
    to_list: list[str],
    cc_list: list[str],
    recipient_email: str,
    subject: str,
    body: str,
    attachments: list[AttachmentData],
) -> bytes:
    """Build inner MIME message; BCC recipients are NEVER included in inner headers."""
    inner = EmailMessage()
    inner["From"] = sender_email
    # If this copy is for a BCC recipient not in To/Cc, expose only To (never other BCCs)
    inner["To"] = ", ".join(to_list) if to_list else recipient_email
    if cc_list:
        inner["Cc"] = ", ".join(cc_list)
    inner["Subject"] = subject
    inner.set_content(body)
    for att in attachments:
        maintype, _, subtype = (att.content_type or "application/octet-stream").partition("/")
        inner.add_attachment(
            att.data,
            maintype=maintype or "application",
            subtype=subtype or "octet-stream",
            filename=att.filename,
        )
    return inner.as_bytes()


def _parse_inner_mime(raw_bytes: bytes) -> tuple[str, str, list[AttachmentData]]:
    from email import message_from_bytes

    parsed = message_from_bytes(raw_bytes, policy=default_email_policy)
    subject = str(parsed.get("Subject", ""))
    body_parts: list[str] = []
    attachments: list[AttachmentData] = []

    if parsed.is_multipart():
        for part in parsed.walk():
            if part.is_multipart():
                continue
            disp = part.get_content_disposition()
            ctype = part.get_content_type()
            if disp == "attachment" or part.get_filename():
                payload = part.get_payload(decode=True) or b""
                attachments.append(
                    AttachmentData(
                        filename=part.get_filename() or "attachment.bin",
                        content_type=ctype,
                        data=payload,
                    )
                )
            elif ctype == "text/plain" and not body_parts:
                body_parts.append(str(part.get_content()))
    else:
        body_parts.append(str(parsed.get_content()))

    return subject, "\n".join(body_parts), attachments


def protect_mime(
    *,
    provider: CryptoProvider,
    sender_email: str,
    sender_key_id: str,
    sender_key_epoch: int,
    sender_ml_dsa_sk_b64: str,
    recipient_email: str,
    recipient_key_id: str,
    recipient_key_epoch: int,
    recipient_public_bundle: dict[str, Any],
    to_list: list[str],
    cc_list: list[str],
    subject: str,
    body: str,
    attachments: list[AttachmentData] | None = None,
    message_id: str | None = None,
) -> ProtectedEnvelope:
    """Encrypt & sign inner MIME for a single recipient inside application/x-cipheriq-envelope."""
    norm_tx = sender_email.strip().lower()
    norm_rx = recipient_email.strip().lower()
    msg_id = message_id or str(uuid4())
    created_at = datetime.now(timezone.utc).isoformat()

    inner_bytes = _build_inner_mime(
        sender_email=norm_tx,
        to_list=to_list,
        cc_list=cc_list,
        recipient_email=norm_rx,
        subject=subject,
        body=body,
        attachments=attachments or [],
    )

    ml_kem_pk = str(recipient_public_bundle.get("ml_kem_768_pk", ""))
    x25519_pk = str(recipient_public_bundle.get("x25519_pk", ""))
    if not ml_kem_pk or not x25519_pk:
        raise UntrustedKeyError("Recipient public bundle missing ml_kem_768_pk or x25519_pk")

    eph_x_pk_b64, ml_kem_ct_b64, cek = provider.encapsulate_hybrid(
        recipient_ml_kem_pk_b64=ml_kem_pk,
        recipient_x25519_pk_b64=x25519_pk,
    )

    envelope: dict[str, Any] = {
        "version": ENVELOPE_VERSION,
        "profile": HYBRID_PROFILE,
        "message_id": msg_id,
        "sender_email": norm_tx,
        "sender_key_id": sender_key_id,
        "sender_key_epoch": sender_key_epoch,
        "recipient_email": norm_rx,
        "recipient_key_id": recipient_key_id,
        "recipient_key_epoch": recipient_key_epoch,
        "created_at": created_at,
        "content_type": "message/rfc822",
        "ephemeral_x25519_pk": eph_x_pk_b64,
        "ml_kem_ct": ml_kem_ct_b64,
    }
    aad = _canonical_aad_bytes(envelope)
    nonce_b64, ciphertext_b64 = provider.aead_encrypt(key=cek, plaintext=inner_bytes, aad=aad)
    envelope["nonce"] = nonce_b64
    envelope["ciphertext"] = ciphertext_b64
    envelope["signature_profile"] = "ML-DSA-65"
    transcript = _signing_transcript(aad, envelope)
    envelope["signature"] = provider.sign(ml_dsa_sk_b64=sender_ml_dsa_sk_b64, message=transcript)

    raw_json = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(raw_json) > MAX_ENVELOPE_BYTES:
        raise InvalidEnvelopeError("Protected envelope exceeds maximum allowed size")

    # Outer MIME keeps routing headers only — zero subject/body plaintext!
    outer = EmailMessage()
    outer["From"] = norm_tx
    outer["To"] = norm_rx
    outer["Subject"] = "[CipherIQ PQC Protected]"
    outer["Message-ID"] = f"<{msg_id}@cipheriq.envelope>"
    outer["X-CipherIQ-Profile"] = HYBRID_PROFILE
    outer["X-CipherIQ-Message-ID"] = msg_id
    outer.set_content(
        raw_json,
        maintype="application",
        subtype="x-cipheriq-envelope",
        cte="base64",
    )

    return ProtectedEnvelope(
        message_id=msg_id,
        recipient_email=norm_rx,
        envelope_json=raw_json,
        envelope_sha256=hashlib.sha256(raw_json).hexdigest(),
        mime_message=outer,
    )


def extract_envelope_bytes_from_mime(mime_msg: EmailMessage) -> bytes | None:
    """Extract raw application/x-cipheriq-envelope payload bytes from an email, or None if legacy."""
    if mime_msg.get_content_type() == MIME_CONTENT_TYPE:
        raw = mime_msg.get_payload(decode=True)
        return raw if isinstance(raw, bytes) else None
    if mime_msg.is_multipart():
        for part in mime_msg.walk():
            if part.get_content_type() == MIME_CONTENT_TYPE:
                raw = part.get_payload(decode=True)
                return raw if isinstance(raw, bytes) else None
    return None


def verify_and_open(
    *,
    provider: CryptoProvider,
    envelope_bytes: bytes,
    expected_recipient_email: str,
    recipient_keys_by_epoch: dict[int, dict[str, str]],
    sender_bundle_record: dict[str, Any],
    replay_cache: ReplayCache | None = None,
    enforce_replay: bool = True,
) -> OpenedMessage:
    """Fail-closed verification & decryption: releases plaintext ONLY after all checks pass."""
    if not envelope_bytes or len(envelope_bytes) > MAX_ENVELOPE_BYTES:
        raise InvalidEnvelopeError("Envelope is empty or exceeds maximum allowed size")

    try:
        parsed = json.loads(envelope_bytes.decode("utf-8"))
    except Exception as exc:
        raise InvalidEnvelopeError("Envelope payload is not valid UTF-8 JSON") from exc

    if not isinstance(parsed, dict):
        raise InvalidEnvelopeError("Envelope root must be a JSON object")

    keys = set(parsed.keys())
    if keys != ALL_ENVELOPE_KEYS:
        missing = sorted(ALL_ENVELOPE_KEYS - keys)
        unknown = sorted(keys - ALL_ENVELOPE_KEYS)
        raise InvalidEnvelopeError(
            f"Envelope schema mismatch (missing={missing}, unknown={unknown})"
        )

    if parsed["version"] != ENVELOPE_VERSION:
        raise InvalidEnvelopeError(f"Unsupported envelope version: {parsed['version']}")

    if parsed["profile"] != HYBRID_PROFILE:
        raise UnsupportedProfileError(f"Unsupported profile: {parsed['profile']}")

    if parsed["signature_profile"] != "ML-DSA-65":
        raise UnsupportedProfileError(f"Unsupported signature profile: {parsed['signature_profile']}")

    norm_expected_rx = expected_recipient_email.strip().lower()
    if str(parsed["recipient_email"]).strip().lower() != norm_expected_rx:
        raise AuthFailedError("Envelope recipient does not match local endpoint identity")

    sender_status = str(sender_bundle_record.get("status", ""))
    if sender_status != "active":
        raise UntrustedKeyError(f"Sender key status is '{sender_status}', not active")

    sender_email = str(parsed["sender_email"]).strip().lower()
    dir_email = str(sender_bundle_record.get("email", "")).strip().lower()
    if dir_email and dir_email != sender_email:
        raise UntrustedKeyError("Sender email does not match directory bundle owner")

    sender_pub = sender_bundle_record.get("public_bundle") or {}
    ml_dsa_pk = str(sender_pub.get("ml_dsa_65_pk", ""))
    if not ml_dsa_pk:
        raise UntrustedKeyError("Sender bundle missing ML-DSA-65 verification key")

    aad = _canonical_aad_bytes(parsed)
    transcript = _signing_transcript(aad, parsed)
    if not provider.verify(
        ml_dsa_pk_b64=ml_dsa_pk,
        message=transcript,
        signature_b64=str(parsed["signature"]),
    ):
        raise AuthFailedError("ML-DSA-65 envelope signature verification failed")

    rx_epoch = int(parsed["recipient_key_epoch"])
    epoch_keys = recipient_keys_by_epoch.get(rx_epoch)
    if epoch_keys is None and len(recipient_keys_by_epoch) == 1:
        epoch_keys = next(iter(recipient_keys_by_epoch.values()))
    if epoch_keys is None:
        raise AuthFailedError(f"No local private key material for recipient epoch {rx_epoch}")

    cek = provider.decapsulate_hybrid(
        recipient_ml_kem_sk_b64=epoch_keys["ml_kem_768_sk"],
        recipient_x25519_sk_b64=epoch_keys["x25519_sk"],
        ephemeral_x25519_pk_b64=str(parsed["ephemeral_x25519_pk"]),
        ml_kem_ct_b64=str(parsed["ml_kem_ct"]),
    )
    inner_bytes = provider.aead_decrypt(
        key=cek,
        nonce_b64=str(parsed["nonce"]),
        ciphertext_b64=str(parsed["ciphertext"]),
        aad=aad,
    )

    env_sha = hashlib.sha256(envelope_bytes).hexdigest()
    if replay_cache is not None and enforce_replay:
        replay_cache.check_and_record(
            message_id=str(parsed["message_id"]),
            sender_email=sender_email,
            recipient_email=norm_expected_rx,
            envelope_sha256=env_sha,
        )

    subject, body, attachments = _parse_inner_mime(inner_bytes)
    return OpenedMessage(
        message_id=str(parsed["message_id"]),
        profile=str(parsed["profile"]),
        sender_email=sender_email,
        recipient_email=norm_expected_rx,
        sender_key_epoch=int(parsed["sender_key_epoch"]),
        recipient_key_epoch=rx_epoch,
        created_at=str(parsed["created_at"]),
        subject=subject,
        body=body,
        attachments=attachments,
    )
