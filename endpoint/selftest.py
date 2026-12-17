"""Hour-1 Sprint 0 liboqs self-test for HYBRID_PQC_V1 primitives."""

import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import oqs


def run_selftest() -> None:
    kem_alg = "ML-KEM-768"
    sig_alg = "ML-DSA-65"

    assert oqs.is_kem_enabled(kem_alg), f"{kem_alg} is not enabled in liboqs"
    assert oqs.is_sig_enabled(sig_alg), f"{sig_alg} is not enabled in liboqs"

    # 1. Recipient ML-KEM-768 + X25519 keypairs
    with oqs.KeyEncapsulation(kem_alg) as recipient_kem:
        kem_pk = recipient_kem.generate_keypair()
        x_rx_sk = X25519PrivateKey.generate()
        x_rx_pk = x_rx_sk.public_key()

        # 2. Sender ephemeral X25519 + ML-KEM-768 encapsulation
        with oqs.KeyEncapsulation(kem_alg) as sender_kem:
            kem_ct, kem_ss_tx = sender_kem.encap_secret(kem_pk)

        x_tx_sk = X25519PrivateKey.generate()
        x_tx_pk = x_tx_sk.public_key()
        x_ss_tx = x_tx_sk.exchange(x_rx_pk)

        # 3. Domain-separated HKDF-SHA256 combiner
        context_info = b"CipherIQ-HYBRID_PQC_V1-AES256GCM-v1"
        salt = x_tx_pk.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        ikm_tx = kem_ss_tx + x_ss_tx
        cek_tx = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=context_info,
        ).derive(ikm_tx)

        # 4. AES-256-GCM AEAD encryption + ML-DSA-65 signature over canonical transcript
        nonce = os.urandom(12)
        aad = b"application/x-cipheriq-envelope;profile=HYBRID_PQC_V1"
        plaintext = b"CipherIQ Sprint 0 synthetic PQC lab self-test payload"
        ciphertext = AESGCM(cek_tx).encrypt(nonce, plaintext, aad)

        transcript = aad + salt + kem_ct + nonce + ciphertext
        with oqs.Signature(sig_alg) as signer:
            sig_pk = signer.generate_keypair()
            signature = signer.sign(transcript)

        # 5. Recipient verification and decryption
        with oqs.Signature(sig_alg) as verifier:
            assert verifier.verify(transcript, signature, sig_pk), "ML-DSA-65 signature failed"

        kem_ss_rx = recipient_kem.decap_secret(kem_ct)
        x_ss_rx = x_rx_sk.exchange(x_tx_pk)
        cek_rx = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=context_info,
        ).derive(kem_ss_rx + x_ss_rx)

        recovered = AESGCM(cek_rx).decrypt(nonce, ciphertext, aad)
        assert recovered == plaintext, "Decrypted plaintext mismatch"

        # 6. Negative tamper check: fail closed on modified ciphertext
        tampered = bytearray(ciphertext)
        tampered[0] ^= 0xFF
        try:
            AESGCM(cek_rx).decrypt(nonce, bytes(tampered), aad)
        except InvalidTag:
            pass
        else:
            raise AssertionError("Tampered ciphertext was not rejected")

    print(
        f"PASS: liboqs {oqs.oqs_version()} ({kem_alg} + X25519 + HKDF-SHA256 + AES-256-GCM + {sig_alg})"
    )


if __name__ == "__main__":
    try:
        run_selftest()
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
