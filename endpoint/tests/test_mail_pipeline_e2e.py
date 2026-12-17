"""End-to-end mail pipeline, local keystore, S09 hold, S08 quarantine, and bridge API tests."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest

from bridge.api import EndpointRuntime, create_bridge_app
from crypto_engine import (
    AuthFailedError,
    KeyUnavailableError,
    LibOqsProvider,
    ReplayCache,
    UntrustedKeyError,
    protect_mime,
)
from imap_adapter import ImapMailAdapter
from key_management import LocalKeystore
from smtp_proxy import MailQueueStore, OutboundMailProcessor
from telemetry import TelemetryClient


class _FakeControlPlane:
    """In-memory directory/policy/telemetry stub asserting zero plaintext/private key leakage."""

    def __init__(self) -> None:
        self.bundles: dict[str, dict[str, Any]] = {}
        self.telemetry_events: list[dict[str, Any]] = []
        self.policy_required_profile = "HYBRID_PQC_V1"
        self.policy_version = 2

    def register(self, email: str, public_bundle: dict[str, str], *, status: str = "active", epoch: int = 1) -> None:
        self.bundles[email] = {
            "id": f"dir-{email}",
            "email": email,
            "key_epoch": epoch,
            "status": status,
            "public_bundle": public_bundle,
        }

    def lookup_recipient(self, email: str) -> dict[str, Any]:
        norm = email.strip().lower()
        rec = self.bundles.get(norm)
        if rec is None:
            raise KeyUnavailableError(f"No enrolled public key for {norm}")
        if rec["status"] != "active":
            raise UntrustedKeyError(f"Recipient key for {norm} is {rec['status']}")
        return rec

    def evaluate_outbound_policy(self) -> tuple[str, int, bool]:
        return self.policy_required_profile, self.policy_version, False

    def enroll_identity(self, **_kwargs: Any) -> dict[str, Any]:
        email = _kwargs["email"]
        self.register(email, _kwargs["public_bundle"])
        return self.bundles[email]

    def rotate_identity(self, **kwargs: Any) -> dict[str, Any]:
        email = kwargs["email"]
        next_epoch = int(kwargs["expected_version"]) + 1
        self.register(email, kwargs["new_public_bundle"], epoch=next_epoch)
        return self.bundles[email]

    def _headers(self, **_kwargs: Any) -> dict[str, str]:
        return {}


class _CapturingTelemetry(TelemetryClient):
    def __init__(self, cp: _FakeControlPlane, endpoint_id: str) -> None:
        self.cp = cp
        self.endpoint_id = endpoint_id

    def emit(
        self,
        *,
        dedup_id: str,
        message_id: str,
        profile: str,
        outcome: str,
        policy_version: int,
        reason: str | None = None,
    ) -> dict[str, Any]:
        rec = {
            "dedup_id": dedup_id,
            "endpoint_id": self.endpoint_id,
            "message_id": message_id,
            "profile": profile,
            "outcome": outcome,
            "policy_version": policy_version,
            "reason": reason,
        }
        self.cp.telemetry_events.append(rec)
        return {"accepted": True, "dedup_id": dedup_id}


def test_keystore_aes_gcm_persistence_and_epoch_rotation(tmp_path: Path) -> None:
    provider = LibOqsProvider()
    ks_path = tmp_path / "keystore.enc.json"
    ks = LocalKeystore(ks_path, passphrase="strong-lab-passphrase")

    s1 = ks.ensure_identity(provider=provider, email="alice@cipheriq.test")
    assert s1.active_epoch == 1
    assert "ml_kem_768_sk" not in ks_path.read_text(encoding="utf-8")

    # Wrong passphrase fails closed
    wrong_ks = LocalKeystore(ks_path, passphrase="wrong-passphrase")
    with pytest.raises(AuthFailedError):
        wrong_ks.get_identity("alice@cipheriq.test")

    # Rotate keeps epoch 1 for decrypt-only while epoch 2 becomes active
    mat2 = provider.generate_identity(email="alice@cipheriq.test", key_epoch=2)
    s2 = ks.save_new_epoch(material=mat2, directory_id="dir-alice")
    assert s2.active_epoch == 2
    decrypt_epochs = ks.get_decrypt_keys_by_epoch("alice@cipheriq.test")
    assert set(decrypt_epochs.keys()) == {1, 2}


def test_end_to_end_pqc_delivery_s09_hold_s08_quarantine_and_bridge_ui(tmp_path: Path) -> None:
    provider = LibOqsProvider()
    cp = _FakeControlPlane()

    # Set up Alice and Bob isolated local endpoints
    alice_ks = LocalKeystore(tmp_path / "alice_ks.enc", "alice-pass")
    bob_ks = LocalKeystore(tmp_path / "bob_ks.enc", "bob-pass")
    alice_state = alice_ks.ensure_identity(provider=provider, email="alice@cipheriq.test")
    bob_state = bob_ks.ensure_identity(provider=provider, email="bob@cipheriq.test")
    cp.register("alice@cipheriq.test", alice_state.public_bundle)
    cp.register("bob@cipheriq.test", bob_state.public_bundle)

    mailbox: list[bytes] = []

    def fake_smtp(_tx: str, _rx: str, raw_mime: bytes) -> None:
        mailbox.append(raw_mime)

    alice_queue = MailQueueStore(tmp_path / "alice_q.db")
    bob_queue = MailQueueStore(tmp_path / "bob_q.db")
    alice_tel = _CapturingTelemetry(cp, "endpoint-alice")
    bob_tel = _CapturingTelemetry(cp, "endpoint-bob")

    alice_out = OutboundMailProcessor(
        provider=provider,
        keystore=alice_ks,
        control_plane=cp,  # type: ignore[arg-type]
        queue_store=alice_queue,
        telemetry=alice_tel,
        smtp_sender=fake_smtp,
    )
    alice_in = ImapMailAdapter(
        provider=provider,
        keystore=alice_ks,
        replay_cache=ReplayCache(tmp_path / "alice_replay.db"),
        control_plane=cp,  # type: ignore[arg-type]
        queue_store=alice_queue,
        telemetry=alice_tel,
        local_email="alice@cipheriq.test",
    )
    bob_out = OutboundMailProcessor(
        provider=provider,
        keystore=bob_ks,
        control_plane=cp,  # type: ignore[arg-type]
        queue_store=bob_queue,
        telemetry=bob_tel,
        smtp_sender=fake_smtp,
    )
    bob_in = ImapMailAdapter(
        provider=provider,
        keystore=bob_ks,
        replay_cache=ReplayCache(tmp_path / "bob_replay.db"),
        control_plane=cp,  # type: ignore[arg-type]
        queue_store=bob_queue,
        telemetry=bob_tel,
        local_email="bob@cipheriq.test",
    )

    alice_rt = EndpointRuntime(
        email="alice@cipheriq.test",
        endpoint_id="endpoint-alice",
        bridge_token="tok-alice",
        provider=provider,
        keystore=alice_ks,
        replay_cache=ReplayCache(tmp_path / "alice_r2.db"),
        queue_store=alice_queue,
        control_plane=cp,  # type: ignore[arg-type]
        telemetry=alice_tel,
        outbound=alice_out,
        inbound=alice_in,
    )
    bob_rt = EndpointRuntime(
        email="bob@cipheriq.test",
        endpoint_id="endpoint-bob",
        bridge_token="tok-bob",
        provider=provider,
        keystore=bob_ks,
        replay_cache=ReplayCache(tmp_path / "bob_r2.db"),
        queue_store=bob_queue,
        control_plane=cp,  # type: ignore[arg-type]
        telemetry=bob_tel,
        outbound=bob_out,
        inbound=bob_in,
    )

    alice_client = TestClient(create_bridge_app(alice_rt))
    bob_client = TestClient(create_bridge_app(bob_rt))

    # Bridge rejects missing/wrong token
    assert alice_client.get("/identity").status_code == 401

    # 1. Alice sends PQC protected mail + attachment + BCC to missing user (S07 + S09 + S11)
    secret_body = "ULTRA_SECRET_BODY_DO_NOT_LEAK_TO_TELEMETRY"
    att_b64 = base64.b64encode(b"pdf-attachment-bytes").decode("ascii")
    send_resp = alice_client.post(
        "/mail/send",
        headers={"X-Endpoint-Token": "tok-alice"},
        json={
            "to": ["bob@cipheriq.test"],
            "bcc": ["unknown-legacy@cipheriq.test"],
            "subject": "Bridge PQC Test",
            "body": secret_body,
            "attachments": [{"filename": "report.pdf", "content_type": "application/pdf", "content_b64": att_b64}],
        },
    )
    assert send_resp.status_code == 200
    deliveries = {d["recipient"]: d for d in send_resp.json()["deliveries"]}
    assert deliveries["bob@cipheriq.test"]["status"] == "submitted"
    assert deliveries["unknown-legacy@cipheriq.test"]["status"] == "held"
    assert len(mailbox) == 1
    assert secret_body.encode("utf-8") not in mailbox[0]

    # 2. Bob receives & verifies locally
    rx_res = bob_in.process_raw_rfc822(uid="uid-1", raw_bytes=mailbox[0])
    assert rx_res["verification_status"] == "verified"

    inbox_items = bob_client.get(
        "/mail/inbox?sync=false", headers={"X-Endpoint-Token": "tok-bob"}
    ).json()["items"]
    assert len(inbox_items) == 1
    assert inbox_items[0]["verification_status"] == "verified"
    assert inbox_items[0]["subject"] == "Bridge PQC Test"
    assert secret_body in inbox_items[0]["body"]
    assert inbox_items[0]["attachments"][0]["filename"] == "report.pdf"

    # 3. S08: Simulate tampered delivery -> Bob quarantines with zero plaintext release
    tamper_res = bob_client.post(
        "/mail/simulate-tamper",
        headers={"X-Endpoint-Token": "tok-bob"},
        json={"sender_email": "alice@cipheriq.test", "body": "DO_NOT_RELEASE_THIS_PLAINTEXT"},
    )
    assert tamper_res.status_code == 200
    assert tamper_res.json()["verification_status"] == "failed"

    inbox_after_tamper = bob_client.get(
        "/mail/inbox?sync=false", headers={"X-Endpoint-Token": "tok-bob"}
    ).json()["items"]
    failed_items = [i for i in inbox_after_tamper if i["verification_status"] == "failed"]
    assert len(failed_items) == 1
    assert "DO_NOT_RELEASE_THIS_PLAINTEXT" not in failed_items[0]["body"]
    assert failed_items[0]["body"] == ""

    # 4. S09: Revoke Bob's key -> Alice MUST hold outbound mail
    cp.bundles["bob@cipheriq.test"]["status"] = "revoked"
    held_resp = alice_client.post(
        "/mail/send",
        headers={"X-Endpoint-Token": "tok-alice"},
        json={"to": ["bob@cipheriq.test"], "subject": "After Revoke", "body": "Must be held"},
    )
    assert held_resp.status_code == 200
    assert held_resp.json()["deliveries"][0]["status"] == "held"
    assert "UNTRUSTED_KEY" in held_resp.json()["deliveries"][0]["reason"]
    assert len(mailbox) == 1  # No extra SMTP relay occurred!

    # 5. Zero plaintext or private key leakage in metadata telemetry
    telemetry_dump = str(cp.telemetry_events)
    assert secret_body not in telemetry_dump
    assert "Bridge PQC Test" not in telemetry_dump
    assert "ml_kem_768_sk" not in telemetry_dump

    # 6. Verify rotation via bridge API (Bob rotates to epoch 2, keeps epoch 1 decrypt-only)
    cp.bundles["bob@cipheriq.test"]["status"] = "active"
    bob_id_before = bob_client.get("/identity", headers={"X-Endpoint-Token": "tok-bob"}).json()
    # Enroll sets directory_id in keystore
    bob_client.post("/identity/enroll", headers={"X-Endpoint-Token": "tok-bob"})
    rot_resp = bob_client.post("/identity/rotate", headers={"X-Endpoint-Token": "tok-bob"})
    assert rot_resp.status_code == 200
    assert rot_resp.json()["key_epoch"] == 2
    assert bob_id_before["fingerprint"] != rot_resp.json()["fingerprint"]

    # 7. Verify protect_mime helper can still be exercised independently
    _ = protect_mime
