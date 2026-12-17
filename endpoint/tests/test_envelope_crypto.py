"""Crypto envelope unit & negative tests: S07 round-trip, S08 tamper/wrong-key/downgrade, S10 replay, S11 BCC."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from crypto_engine import (
    AttachmentData,
    AuthFailedError,
    InvalidEnvelopeError,
    LibOqsProvider,
    ReplayCache,
    ReplayError,
    UnsupportedProfileError,
    UntrustedKeyError,
    extract_envelope_bytes_from_mime,
    protect_mime,
    verify_and_open,
)


def _active_record(email: str, mat_bundle: dict[str, str], epoch: int = 1) -> dict[str, object]:
    return {
        "id": f"dir-{email}",
        "email": email,
        "key_epoch": epoch,
        "status": "active",
        "public_bundle": mat_bundle,
    }


def test_s07_hybrid_envelope_roundtrip_with_attachment(tmp_path: Path) -> None:
    provider = LibOqsProvider()
    alice = provider.generate_identity(email="alice@cipheriq.test")
    bob = provider.generate_identity(email="bob@cipheriq.test")
    replay = ReplayCache(tmp_path / "replay.db")

    att_bytes = b"\x89PNG\r\n\x1a\nsynthetic-attachment-payload"
    protected = protect_mime(
        provider=provider,
        sender_email=alice.email,
        sender_key_id="dir-alice",
        sender_key_epoch=1,
        sender_ml_dsa_sk_b64=alice.private_keys["ml_dsa_65_sk"],
        recipient_email=bob.email,
        recipient_key_id="dir-bob",
        recipient_key_epoch=1,
        recipient_public_bundle=bob.public_bundle,
        to_list=[bob.email],
        cc_list=[],
        subject="Confidential Quarterly Brief",
        body="Hello Bob, attached is the protected report.",
        attachments=[AttachmentData("brief.png", "image/png", att_bytes)],
    )

    wire = protected.mime_message.as_bytes()
    # Relay MUST NOT contain plaintext subject, body, or attachment bytes
    assert b"Confidential Quarterly Brief" not in wire
    assert b"protected report" not in wire
    assert att_bytes not in wire

    env_bytes = extract_envelope_bytes_from_mime(protected.mime_message)
    assert env_bytes is not None

    opened = verify_and_open(
        provider=provider,
        envelope_bytes=env_bytes,
        expected_recipient_email=bob.email,
        recipient_keys_by_epoch={1: bob.private_keys},
        sender_bundle_record=_active_record(alice.email, alice.public_bundle),
        replay_cache=replay,
    )
    assert opened.subject == "Confidential Quarterly Brief"
    assert "protected report" in opened.body
    assert len(opened.attachments) == 1
    assert opened.attachments[0].filename == "brief.png"
    assert opened.attachments[0].data == att_bytes


def test_s08_tamper_wrong_key_revoked_sender_and_downgrade_fail_closed(tmp_path: Path) -> None:
    provider = LibOqsProvider()
    alice = provider.generate_identity(email="alice@cipheriq.test")
    bob = provider.generate_identity(email="bob@cipheriq.test")
    eve = provider.generate_identity(email="eve@cipheriq.test")
    replay = ReplayCache(tmp_path / "replay.db")

    protected = protect_mime(
        provider=provider,
        sender_email=alice.email,
        sender_key_id="dir-alice",
        sender_key_epoch=1,
        sender_ml_dsa_sk_b64=alice.private_keys["ml_dsa_65_sk"],
        recipient_email=bob.email,
        recipient_key_id="dir-bob",
        recipient_key_epoch=1,
        recipient_public_bundle=bob.public_bundle,
        to_list=[bob.email],
        cc_list=[],
        subject="Secret",
        body="Never release plaintext on error.",
    )
    raw = json.loads(protected.envelope_json.decode("utf-8"))
    alice_rec = _active_record(alice.email, alice.public_bundle)

    # 1. Ciphertext tamper -> AUTH_FAILED
    bad_ct = dict(raw)
    ct_arr = bytearray(base64.b64decode(bad_ct["ciphertext"]))
    ct_arr[0] ^= 0xFF
    bad_ct["ciphertext"] = base64.b64encode(bytes(ct_arr)).decode("ascii")
    with pytest.raises(AuthFailedError):
        verify_and_open(
            provider=provider,
            envelope_bytes=json.dumps(bad_ct).encode("utf-8"),
            expected_recipient_email=bob.email,
            recipient_keys_by_epoch={1: bob.private_keys},
            sender_bundle_record=alice_rec,
            replay_cache=replay,
        )

    # 2. Header/AAD tamper -> AUTH_FAILED
    bad_hdr = dict(raw)
    bad_hdr["sender_key_epoch"] = 99
    with pytest.raises(AuthFailedError):
        verify_and_open(
            provider=provider,
            envelope_bytes=json.dumps(bad_hdr).encode("utf-8"),
            expected_recipient_email=bob.email,
            recipient_keys_by_epoch={1: bob.private_keys},
            sender_bundle_record=alice_rec,
            replay_cache=replay,
        )

    # 3. Wrong recipient key (Eve tries to open Bob's envelope) -> AUTH_FAILED
    with pytest.raises(AuthFailedError):
        verify_and_open(
            provider=provider,
            envelope_bytes=protected.envelope_json,
            expected_recipient_email=bob.email,
            recipient_keys_by_epoch={1: eve.private_keys},
            sender_bundle_record=alice_rec,
            replay_cache=replay,
        )

    # 4. Revoked sender key -> UNTRUSTED_KEY
    revoked_alice = {**alice_rec, "status": "revoked"}
    with pytest.raises(UntrustedKeyError):
        verify_and_open(
            provider=provider,
            envelope_bytes=protected.envelope_json,
            expected_recipient_email=bob.email,
            recipient_keys_by_epoch={1: bob.private_keys},
            sender_bundle_record=revoked_alice,
            replay_cache=replay,
        )

    # 5. Downgrade / unsupported profile -> UNSUPPORTED_PROFILE
    bad_prof = dict(raw)
    bad_prof["profile"] = "CLASSICAL_LEGACY"
    with pytest.raises(UnsupportedProfileError):
        verify_and_open(
            provider=provider,
            envelope_bytes=json.dumps(bad_prof).encode("utf-8"),
            expected_recipient_email=bob.email,
            recipient_keys_by_epoch={1: bob.private_keys},
            sender_bundle_record=alice_rec,
            replay_cache=replay,
        )

    # 6. Unknown critical field injection -> INVALID_ENVELOPE
    bad_extra = dict(raw)
    bad_extra["extra_critical"] = "unexpected"
    with pytest.raises(InvalidEnvelopeError):
        verify_and_open(
            provider=provider,
            envelope_bytes=json.dumps(bad_extra).encode("utf-8"),
            expected_recipient_email=bob.email,
            recipient_keys_by_epoch={1: bob.private_keys},
            sender_bundle_record=alice_rec,
            replay_cache=replay,
        )


def test_s10_durable_replay_rejected_and_s11_bcc_isolated(tmp_path: Path) -> None:
    provider = LibOqsProvider()
    alice = provider.generate_identity(email="alice@cipheriq.test")
    bob = provider.generate_identity(email="bob@cipheriq.test")
    charlie = provider.generate_identity(email="charlie@cipheriq.test")
    db_path = tmp_path / "replay.db"
    replay1 = ReplayCache(db_path)

    # S11: Send to Bob + BCC Charlie; Bob's envelope must NOT mention Charlie
    env_bob = protect_mime(
        provider=provider,
        sender_email=alice.email,
        sender_key_id="dir-alice",
        sender_key_epoch=1,
        sender_ml_dsa_sk_b64=alice.private_keys["ml_dsa_65_sk"],
        recipient_email=bob.email,
        recipient_key_id="dir-bob",
        recipient_key_epoch=1,
        recipient_public_bundle=bob.public_bundle,
        to_list=[bob.email],
        cc_list=[],
        subject="Board Notice",
        body="Body text",
        message_id="msg-s10-s11",
    )
    assert b"charlie" not in env_bob.envelope_json.lower()

    alice_rec = _active_record(alice.email, alice.public_bundle)
    opened = verify_and_open(
        provider=provider,
        envelope_bytes=env_bob.envelope_json,
        expected_recipient_email=bob.email,
        recipient_keys_by_epoch={1: bob.private_keys},
        sender_bundle_record=alice_rec,
        replay_cache=replay1,
    )
    assert "charlie" not in opened.body.lower()

    # S10: Re-open ReplayCache across restart -> duplicate delivery rejected with REPLAY
    replay2 = ReplayCache(db_path)
    with pytest.raises(ReplayError):
        verify_and_open(
            provider=provider,
            envelope_bytes=env_bob.envelope_json,
            expected_recipient_email=bob.email,
            recipient_keys_by_epoch={1: bob.private_keys},
            sender_bundle_record=alice_rec,
            replay_cache=replay2,
        )

    # Charlie's separate BCC envelope opens cleanly for Charlie
    env_charlie = protect_mime(
        provider=provider,
        sender_email=alice.email,
        sender_key_id="dir-alice",
        sender_key_epoch=1,
        sender_ml_dsa_sk_b64=alice.private_keys["ml_dsa_65_sk"],
        recipient_email=charlie.email,
        recipient_key_id="dir-charlie",
        recipient_key_epoch=1,
        recipient_public_bundle=charlie.public_bundle,
        to_list=[bob.email],
        cc_list=[],
        subject="Board Notice",
        body="Body text",
        message_id="msg-s10-s11",
    )
    opened_c = verify_and_open(
        provider=provider,
        envelope_bytes=env_charlie.envelope_json,
        expected_recipient_email=charlie.email,
        recipient_keys_by_epoch={1: charlie.private_keys},
        sender_bundle_record=alice_rec,
        replay_cache=replay2,
    )
    assert opened_c.subject == "Board Notice"
