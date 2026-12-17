"""Eval 1 HYBRID_PQC_V1 KAT & round-trip proof (ML-KEM-768 + X25519 + HKDF-SHA256 + AES-256-GCM + ML-DSA-65)."""

from dataclasses import dataclass
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import oqs

HYBRID_PROFILE = "HYBRID_PQC_V1"
KEM_ALGORITHM = "ML-KEM-768"
SIG_ALGORITHM = "ML-DSA-65"
CONTEXT_INFO = b"CipherIQ-HYBRID_PQC_V1-AES256GCM-v1"

# Deterministic RFC 5869 Test Case 1 Known-Answer Vector for HKDF-SHA256
RFC5869_TC1_IKM = bytes.fromhex("0b" * 22)
RFC5869_TC1_SALT = bytes.fromhex("000102030405060708090a0b0c")
RFC5869_TC1_INFO = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
RFC5869_TC1_EXPECTED_OKM = bytes.fromhex(
    "3cb25f25faacd57a90434f64d0362f2a"
    "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    "34007208d5b887185865"
)


@dataclass(frozen=True)
class HybridEnvelopeVector:
    aad: bytes
    salt: bytes
    kem_ct: bytes
    nonce: bytes
    ciphertext: bytes
    signature: bytes
    sender_sig_pk: bytes


def verify_hkdf_rfc5869_kat() -> None:
    """Verify deterministic HKDF-SHA256 Known-Answer Test vector (RFC 5869 Case 1)."""
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=42,
        salt=RFC5869_TC1_SALT,
        info=RFC5869_TC1_INFO,
    ).derive(RFC5869_TC1_IKM)
    assert derived == RFC5869_TC1_EXPECTED_OKM, "HKDF-SHA256 RFC 5869 KAT mismatch"


def derive_hybrid_cek(*, kem_ss: bytes, x25519_ss: bytes, salt: bytes) -> bytes:
    """Combine ML-KEM-768 and X25519 shared secrets via domain-separated HKDF-SHA256."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=CONTEXT_INFO,
    ).derive(kem_ss + x25519_ss)


def run_hybrid_kat_proof() -> dict[str, str]:
    """Execute RFC 5869 KAT + live liboqs hybrid round-trip + negative checks."""
    verify_hkdf_rfc5869_kat()

    assert oqs.is_kem_enabled(KEM_ALGORITHM), f"{KEM_ALGORITHM} unavailable"
    assert oqs.is_sig_enabled(SIG_ALGORITHM), f"{SIG_ALGORITHM} unavailable"

    plaintext = b"CipherIQ Eval 1 Hybrid PQC Proof Payload"
    aad = b"application/x-cipheriq-envelope;profile=HYBRID_PQC_V1;v=1"

    with oqs.KeyEncapsulation(KEM_ALGORITHM) as rx_kem, oqs.KeyEncapsulation(
        KEM_ALGORITHM
    ) as wrong_kem:
        rx_kem_pk = rx_kem.generate_keypair()
        _wrong_pk = wrong_kem.generate_keypair()
        rx_x_sk = X25519PrivateKey.generate()
        rx_x_pk = rx_x_sk.public_key()

        # Sender side
        with oqs.KeyEncapsulation(KEM_ALGORITHM) as tx_kem:
            kem_ct, kem_ss_tx = tx_kem.encap_secret(rx_kem_pk)

        tx_x_sk = X25519PrivateKey.generate()
        salt = tx_x_sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        cek_tx = derive_hybrid_cek(
            kem_ss=kem_ss_tx,
            x25519_ss=tx_x_sk.exchange(rx_x_pk),
            salt=salt,
        )
        nonce = os.urandom(12)
        ciphertext = AESGCM(cek_tx).encrypt(nonce, plaintext, aad)
        transcript = aad + salt + kem_ct + nonce + ciphertext

        with oqs.Signature(SIG_ALGORITHM) as signer:
            sig_pk = signer.generate_keypair()
            signature = signer.sign(transcript)

        # Recipient verify & open
        with oqs.Signature(SIG_ALGORITHM) as verifier:
            assert verifier.verify(transcript, signature, sig_pk)
            assert not verifier.verify(transcript + b"\x00", signature, sig_pk)

        kem_ss_rx = rx_kem.decap_secret(kem_ct)
        cek_rx = derive_hybrid_cek(
            kem_ss=kem_ss_rx,
            x25519_ss=rx_x_sk.exchange(tx_x_sk.public_key()),
            salt=salt,
        )
        recovered = AESGCM(cek_rx).decrypt(nonce, ciphertext, aad)
        assert recovered == plaintext

        # Negative 1: Ciphertext tamper must fail closed
        tampered = bytearray(ciphertext)
        tampered[0] ^= 0xFF
        try:
            AESGCM(cek_rx).decrypt(nonce, bytes(tampered), aad)
            raise AssertionError("Tampered ciphertext must raise InvalidTag")
        except InvalidTag:
            pass

        # Negative 2: AAD mismatch must fail closed
        try:
            AESGCM(cek_rx).decrypt(nonce, ciphertext, aad + b";tampered=1")
            raise AssertionError("Mismatched AAD must raise InvalidTag")
        except InvalidTag:
            pass

        # Negative 3: Wrong recipient key must not derive valid CEK
        wrong_ss = wrong_kem.decap_secret(kem_ct)
        wrong_cek = derive_hybrid_cek(
            kem_ss=wrong_ss,
            x25519_ss=rx_x_sk.exchange(tx_x_sk.public_key()),
            salt=salt,
        )
        try:
            AESGCM(wrong_cek).decrypt(nonce, ciphertext, aad)
            raise AssertionError("Wrong key must not decrypt ciphertext")
        except InvalidTag:
            pass

    return {
        "profile": HYBRID_PROFILE,
        "liboqs_version": str(oqs.oqs_version()),
        "kem": KEM_ALGORITHM,
        "kex": "X25519",
        "kdf": "HKDF-SHA256",
        "aead": "AES-256-GCM",
        "signature": SIG_ALGORITHM,
        "status": "PASS",
    }


if __name__ == "__main__":
    print(run_hybrid_kat_proof())
