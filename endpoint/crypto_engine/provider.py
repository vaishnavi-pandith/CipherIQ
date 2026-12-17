"""Replaceable CryptoProvider interface and liboqs HYBRID_PQC_V1 implementation."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import os
from typing import Any, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import oqs

from crypto_engine.errors import AuthFailedError, InvalidEnvelopeError

HYBRID_PROFILE = "HYBRID_PQC_V1"
KEM_ALGORITHM = "ML-KEM-768"
SIG_ALGORITHM = "ML-DSA-65"
HKDF_CONTEXT_INFO = b"CipherIQ-HYBRID_PQC_V1-AES256GCM-v1"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except Exception as exc:
        raise InvalidEnvelopeError("Malformed base64 cryptographic field") from exc


def compute_bundle_fingerprint(public_bundle: dict[str, Any]) -> str:
    """Canonical SHA-256 fingerprint matching backend/app/policies/key_directory.py."""
    canonical = json.dumps(public_bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class IdentityKeyMaterial:
    """Local key epoch material (public bundle + private secret keys kept only at endpoint)."""

    email: str
    profile: str
    key_epoch: int
    fingerprint: str
    public_bundle: dict[str, str]
    private_keys: dict[str, str]


class CryptoProvider(Protocol):
    """Provider abstraction separating protocol logic from liboqs specifics."""

    def capabilities(self) -> dict[str, Any]: ...

    def generate_identity(
        self, *, email: str, key_epoch: int = 1, profile: str = HYBRID_PROFILE
    ) -> IdentityKeyMaterial: ...

    def sign_pop(
        self, *, email: str, profile: str, public_bundle: dict[str, Any], ed25519_sk_b64: str
    ) -> str: ...

    def encapsulate_hybrid(
        self, *, recipient_ml_kem_pk_b64: str, recipient_x25519_pk_b64: str
    ) -> tuple[str, str, bytes]: ...

    def decapsulate_hybrid(
        self,
        *,
        recipient_ml_kem_sk_b64: str,
        recipient_x25519_sk_b64: str,
        ephemeral_x25519_pk_b64: str,
        ml_kem_ct_b64: str,
    ) -> bytes: ...

    def aead_encrypt(self, *, key: bytes, plaintext: bytes, aad: bytes) -> tuple[str, str]: ...

    def aead_decrypt(self, *, key: bytes, nonce_b64: str, ciphertext_b64: str, aad: bytes) -> bytes: ...

    def sign(self, *, ml_dsa_sk_b64: str, message: bytes) -> str: ...

    def verify(self, *, ml_dsa_pk_b64: str, message: bytes, signature_b64: str) -> bool: ...

    def self_test(self) -> dict[str, str]: ...


class LibOqsProvider:
    """Lab-only hybrid PQC provider backed by liboqs 0.12.0 and Python cryptography."""

    def capabilities(self) -> dict[str, Any]:
        return {
            "profile": HYBRID_PROFILE,
            "kem": KEM_ALGORITHM,
            "kex": "X25519",
            "kdf": "HKDF-SHA256",
            "aead": "AES-256-GCM",
            "signature": SIG_ALGORITHM,
            "pop_signature": "Ed25519",
            "liboqs_version": str(oqs.oqs_version()),
            "ml_kem_768_enabled": oqs.is_kem_enabled(KEM_ALGORITHM),
            "ml_dsa_65_enabled": oqs.is_sig_enabled(SIG_ALGORITHM),
        }

    def generate_identity(
        self, *, email: str, key_epoch: int = 1, profile: str = HYBRID_PROFILE
    ) -> IdentityKeyMaterial:
        norm_email = email.strip().lower()
        with oqs.KeyEncapsulation(KEM_ALGORITHM) as kem:
            ml_kem_pk = kem.generate_keypair()
            ml_kem_sk = kem.export_secret_key()

        x_sk = X25519PrivateKey.generate()
        x_pk_bytes = x_sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        x_sk_bytes = x_sk.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )

        with oqs.Signature(SIG_ALGORITHM) as sig:
            ml_dsa_pk = sig.generate_keypair()
            ml_dsa_sk = sig.export_secret_key()

        ed_sk = Ed25519PrivateKey.generate()
        ed_pk_bytes = ed_sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        ed_sk_bytes = ed_sk.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )

        public_bundle = {
            "ml_kem_768_pk": b64e(ml_kem_pk),
            "x25519_pk": b64e(x_pk_bytes),
            "ml_dsa_65_pk": b64e(ml_dsa_pk),
            "ed25519_pk": b64e(ed_pk_bytes),
        }
        private_keys = {
            "ml_kem_768_sk": b64e(ml_kem_sk),
            "x25519_sk": b64e(x_sk_bytes),
            "ml_dsa_65_sk": b64e(ml_dsa_sk),
            "ed25519_sk": b64e(ed_sk_bytes),
        }
        return IdentityKeyMaterial(
            email=norm_email,
            profile=profile,
            key_epoch=key_epoch,
            fingerprint=compute_bundle_fingerprint(public_bundle),
            public_bundle=public_bundle,
            private_keys=private_keys,
        )

    def sign_pop(
        self,
        *,
        email: str,
        profile: str,
        public_bundle: dict[str, Any],
        ed25519_sk_b64: str,
    ) -> str:
        norm_email = email.strip().lower()
        fp = compute_bundle_fingerprint(public_bundle)
        challenge = f"cipheriq-pop-v1:{norm_email}:{profile}:{fp}".encode()
        ed_sk = Ed25519PrivateKey.from_private_bytes(b64d(ed25519_sk_b64))
        sig = ed_sk.sign(challenge)
        return f"ed25519:{b64e(sig)}"

    def _derive_cek(self, *, kem_ss: bytes, x25519_ss: bytes, eph_x_pk_raw: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=eph_x_pk_raw,
            info=HKDF_CONTEXT_INFO,
        ).derive(kem_ss + x25519_ss)

    def encapsulate_hybrid(
        self, *, recipient_ml_kem_pk_b64: str, recipient_x25519_pk_b64: str
    ) -> tuple[str, str, bytes]:
        kem_pk = b64d(recipient_ml_kem_pk_b64)
        rx_x_pk = X25519PublicKey.from_public_bytes(b64d(recipient_x25519_pk_b64))

        with oqs.KeyEncapsulation(KEM_ALGORITHM) as kem:
            ml_kem_ct, kem_ss = kem.encap_secret(kem_pk)

        eph_x_sk = X25519PrivateKey.generate()
        eph_x_pk_raw = eph_x_sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        x25519_ss = eph_x_sk.exchange(rx_x_pk)
        cek = self._derive_cek(kem_ss=kem_ss, x25519_ss=x25519_ss, eph_x_pk_raw=eph_x_pk_raw)
        return b64e(eph_x_pk_raw), b64e(ml_kem_ct), cek

    def decapsulate_hybrid(
        self,
        *,
        recipient_ml_kem_sk_b64: str,
        recipient_x25519_sk_b64: str,
        ephemeral_x25519_pk_b64: str,
        ml_kem_ct_b64: str,
    ) -> bytes:
        try:
            ml_kem_sk = b64d(recipient_ml_kem_sk_b64)
            rx_x_sk = X25519PrivateKey.from_private_bytes(b64d(recipient_x25519_sk_b64))
            eph_x_pk_raw = b64d(ephemeral_x25519_pk_b64)
            eph_x_pk = X25519PublicKey.from_public_bytes(eph_x_pk_raw)
            ml_kem_ct = b64d(ml_kem_ct_b64)

            with oqs.KeyEncapsulation(KEM_ALGORITHM, secret_key=ml_kem_sk) as kem:
                kem_ss = kem.decap_secret(ml_kem_ct)

            x25519_ss = rx_x_sk.exchange(eph_x_pk)
            return self._derive_cek(kem_ss=kem_ss, x25519_ss=x25519_ss, eph_x_pk_raw=eph_x_pk_raw)
        except Exception as exc:
            raise AuthFailedError("Hybrid key decapsulation failed") from exc

    def aead_encrypt(self, *, key: bytes, plaintext: bytes, aad: bytes) -> tuple[str, str]:
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
        return b64e(nonce), b64e(ciphertext)

    def aead_decrypt(self, *, key: bytes, nonce_b64: str, ciphertext_b64: str, aad: bytes) -> bytes:
        nonce = b64d(nonce_b64)
        ciphertext = b64d(ciphertext_b64)
        if len(nonce) != 12:
            raise InvalidEnvelopeError("Invalid AES-GCM nonce length")
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise AuthFailedError("AEAD authentication tag verification failed") from exc

    def sign(self, *, ml_dsa_sk_b64: str, message: bytes) -> str:
        sk_bytes = b64d(ml_dsa_sk_b64)
        with oqs.Signature(SIG_ALGORITHM, secret_key=sk_bytes) as signer:
            sig = signer.sign(message)
        return b64e(sig)

    def verify(self, *, ml_dsa_pk_b64: str, message: bytes, signature_b64: str) -> bool:
        try:
            pk_bytes = b64d(ml_dsa_pk_b64)
            sig_bytes = b64d(signature_b64)
            with oqs.Signature(SIG_ALGORITHM) as verifier:
                return bool(verifier.verify(message, sig_bytes, pk_bytes))
        except Exception:
            return False

    def self_test(self) -> dict[str, str]:
        from crypto_engine.hybrid_kat import run_hybrid_kat_proof

        return run_hybrid_kat_proof()
