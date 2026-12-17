"""Local AES-256-GCM encrypted keystore for endpoint private keys (KEY-02)."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from crypto_engine.errors import AuthFailedError, KeyUnavailableError
from crypto_engine.provider import CryptoProvider, HYBRID_PROFILE, IdentityKeyMaterial

KEYSTORE_AAD = b"CipherIQ-Endpoint-LocalKeystore-v1"
PBKDF2_ITERATIONS = 200_000


@dataclass(frozen=True)
class StoredIdentityState:
    email: str
    profile: str
    active_epoch: int
    directory_id: str | None
    fingerprint: str
    public_bundle: dict[str, str]
    epochs: dict[int, dict[str, Any]]


class LocalKeystore:
    """Encrypts endpoint private keys at rest; never exports secrets to central DB."""

    def __init__(self, path: str | Path, passphrase: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._passphrase = passphrase.encode("utf-8")

    def _derive_key(self, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=PBKDF2_ITERATIONS,
        )
        return kdf.derive(self._passphrase)

    def _load_raw(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"version": 1, "identities": {}}
        try:
            blob = json.loads(self.path.read_text(encoding="utf-8"))
            salt = base64.b64decode(blob["salt"], validate=True)
            nonce = base64.b64decode(blob["nonce"], validate=True)
            ct = base64.b64decode(blob["ciphertext"], validate=True)
        except Exception as exc:
            raise AuthFailedError("Local keystore file is corrupted") from exc

        key = self._derive_key(salt)
        try:
            pt = AESGCM(key).decrypt(nonce, ct, KEYSTORE_AAD)
        except InvalidTag as exc:
            raise AuthFailedError("Invalid keystore passphrase or tampered keystore") from exc
        return json.loads(pt.decode("utf-8"))

    def _save_raw(self, data: dict[str, Any]) -> None:
        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = self._derive_key(salt)
        pt = json.dumps(data, sort_keys=True).encode("utf-8")
        ct = AESGCM(key).encrypt(nonce, pt, KEYSTORE_AAD)
        envelope = {
            "version": 1,
            "kdf": "PBKDF2-SHA256",
            "iterations": PBKDF2_ITERATIONS,
            "salt": base64.b64encode(salt).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ct).decode("ascii"),
        }
        tmp_path = self.path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        os.replace(tmp_path, self.path)

    def get_identity(self, email: str) -> StoredIdentityState | None:
        norm = email.strip().lower()
        data = self._load_raw()
        entry = data.get("identities", {}).get(norm)
        if not entry:
            return None
        active_epoch = int(entry["active_epoch"])
        epochs = {int(k): v for k, v in entry["epochs"].items()}
        active_rec = epochs[active_epoch]
        return StoredIdentityState(
            email=norm,
            profile=str(entry.get("profile", HYBRID_PROFILE)),
            active_epoch=active_epoch,
            directory_id=entry.get("directory_id"),
            fingerprint=str(active_rec["fingerprint"]),
            public_bundle=dict(active_rec["public_bundle"]),
            epochs=epochs,
        )

    def ensure_identity(
        self, *, provider: CryptoProvider, email: str, profile: str = HYBRID_PROFILE
    ) -> StoredIdentityState:
        existing = self.get_identity(email)
        if existing is not None:
            return existing
        mat = provider.generate_identity(email=email, key_epoch=1, profile=profile)
        return self.save_new_epoch(material=mat, directory_id=None)

    def save_new_epoch(
        self, *, material: IdentityKeyMaterial, directory_id: str | None
    ) -> StoredIdentityState:
        norm = material.email.strip().lower()
        data = self._load_raw()
        identities = data.setdefault("identities", {})
        entry = identities.setdefault(
            norm,
            {
                "profile": material.profile,
                "active_epoch": material.key_epoch,
                "directory_id": directory_id,
                "epochs": {},
            },
        )
        entry["profile"] = material.profile
        entry["active_epoch"] = material.key_epoch
        if directory_id is not None:
            entry["directory_id"] = directory_id
        entry["epochs"][str(material.key_epoch)] = {
            "key_epoch": material.key_epoch,
            "fingerprint": material.fingerprint,
            "public_bundle": material.public_bundle,
            "private_keys": material.private_keys,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self._save_raw(data)
        return self.get_identity(norm)  # type: ignore[return-value]

    def update_directory_metadata(
        self, *, email: str, directory_id: str, key_epoch: int
    ) -> StoredIdentityState:
        norm = email.strip().lower()
        data = self._load_raw()
        entry = data.get("identities", {}).get(norm)
        if not entry:
            raise KeyUnavailableError(f"No local identity found for {norm}")
        entry["directory_id"] = directory_id
        entry["active_epoch"] = key_epoch
        self._save_raw(data)
        return self.get_identity(norm)  # type: ignore[return-value]

    def get_active_private_keys(self, email: str) -> dict[str, str]:
        state = self.get_identity(email)
        if state is None:
            raise KeyUnavailableError(f"No local identity for {email}")
        return dict(state.epochs[state.active_epoch]["private_keys"])

    def get_decrypt_keys_by_epoch(self, email: str) -> dict[int, dict[str, str]]:
        state = self.get_identity(email)
        if state is None:
            raise KeyUnavailableError(f"No local identity for {email}")
        return {epoch: dict(rec["private_keys"]) for epoch, rec in state.epochs.items()}
