"""QA-02 crypto & mail overhead benchmark for HYBRID_PQC_V1 (1 KiB, 1 MiB, 10 MiB attachments).

Run where liboqs is installed (the endpoint image builds liboqs 0.12.0)::

    docker compose -f docker-compose.yml -f cyber-range/docker-compose.lab.yml run --rm \
      -v "$PWD/tests/benchmarks/results:/results" endpoint-alice \
      python benchmarks/bench_crypto_mail.py --out /results/crypto_mail.json

What is measured (docs/testing/evaluation.md, "Crypto" and "Mail" rows):

* End-to-end ``protect_mime`` (MIME build + ML-KEM-768/X25519 encapsulation + HKDF +
  AES-256-GCM + ML-DSA-65 signature) and ``verify_and_open`` (signature verify + decapsulation
  + decrypt + MIME parse), p50/p95 over repeated runs.
* Primitive breakdown: hybrid encapsulate / decapsulate, AEAD encrypt / decrypt of the inner
  MIME, ML-DSA-65 sign / verify of the envelope transcript.
* Bytes on the wire vs the original plaintext MIME, and whether each size fits the envelope
  cap (``MAX_ENVELOPE_BYTES``) and the lab Postfix ``message_size_limit``.
* A classical-only application-layer baseline (X25519 + HKDF + AES-256-GCM + Ed25519) on the
  same inner MIME, so the PQC-specific cost is separated from "encrypting at all".
* Peak Python heap per operation (tracemalloc). Native liboqs allocations are not visible to
  tracemalloc; this is stated in the output.

Synthetic data only: attachments are seeded random bytes; no real mail is used.
"""

from __future__ import annotations

import argparse
from email.message import EmailMessage
import json
import os
from pathlib import Path
import platform
import random
import statistics
import sys
import time
import tracemalloc
from typing import Any, Callable

HERE = Path(__file__).resolve().parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: E402

from crypto_engine import (  # noqa: E402
    AttachmentData,
    LibOqsProvider,
    extract_envelope_bytes_from_mime,
    protect_mime,
    verify_and_open,
)
from crypto_engine import envelope as envelope_module  # noqa: E402

SIZES = {"1KiB": 1024, "1MiB": 1024 * 1024, "10MiB": 10 * 1024 * 1024}
DEFAULT_REPEATS = {"1KiB": 50, "1MiB": 15, "10MiB": 5}
POSTFIX_LIMIT = 33_554_432  # cyber-range/postfix/main.cf message_size_limit
SUBJECT = "Synthetic benchmark message"
BODY = "Synthetic benchmark body. " * 20


def _pct(values: list[float], q: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return ordered[idx]


def _summary(ms: list[float]) -> dict[str, float]:
    return {
        "n": len(ms),
        "p50_ms": round(statistics.median(ms), 3),
        "p95_ms": round(_pct(ms, 0.95), 3),
        "min_ms": round(min(ms), 3),
        "max_ms": round(max(ms), 3),
    }


def _time(fn: Callable[[], Any], repeats: int) -> tuple[dict[str, float], int, Any]:
    out = None
    timings = []
    peak = 0
    for i in range(repeats):
        if i == 0:
            tracemalloc.start()
        t0 = time.perf_counter()
        out = fn()
        timings.append((time.perf_counter() - t0) * 1000.0)
        if i == 0:
            _cur, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
    return _summary(timings), peak, out


def _plain_mime(sender: str, rcpt: str, attachment: bytes) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = rcpt
    msg["Subject"] = SUBJECT
    msg.set_content(BODY)
    msg.add_attachment(attachment, maintype="application", subtype="octet-stream", filename="synthetic.bin")
    return msg.as_bytes()


def _classical_baseline(inner: bytes, repeats: int) -> dict[str, Any]:
    """X25519 + HKDF-SHA256 + AES-256-GCM + Ed25519 over the same inner MIME."""
    rx = X25519PrivateKey.generate()
    rx_pub = rx.public_key()
    signer = Ed25519PrivateKey.generate()
    verifier = signer.public_key()

    def seal() -> tuple[bytes, bytes, bytes, bytes]:
        eph = X25519PrivateKey.generate()
        shared = eph.exchange(rx_pub)
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"bench-classical").derive(shared)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, inner, b"aad")
        eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        sig = signer.sign(eph_pub + nonce + ct[-16:])
        return eph_pub, nonce, ct, sig

    seal_t, seal_peak, sealed = _time(seal, repeats)
    eph_pub, nonce, ct, sig = sealed

    def open_() -> bytes:
        verifier.verify(sig, eph_pub + nonce + ct[-16:])
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

        shared = rx.exchange(X25519PublicKey.from_public_bytes(eph_pub))
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"bench-classical").derive(shared)
        return AESGCM(key).decrypt(nonce, ct, b"aad")

    open_t, open_peak, _ = _time(open_, repeats)
    return {
        "seal": seal_t,
        "open": open_t,
        "peak_python_heap_bytes": {"seal": seal_peak, "open": open_peak},
        "overhead_bytes": len(eph_pub) + len(nonce) + 16 + len(sig),
    }


def bench_size(provider: LibOqsProvider, alice: Any, bob: Any, label: str, size: int, repeats: int,
               seed: int) -> dict[str, Any]:
    rng = random.Random(seed + size)
    attachment = rng.randbytes(size)
    plain = _plain_mime(alice.email, bob.email, attachment)

    def protect() -> Any:
        return protect_mime(
            provider=provider,
            sender_email=alice.email, sender_key_id="dir-alice", sender_key_epoch=1,
            sender_ml_dsa_sk_b64=alice.private_keys["ml_dsa_65_sk"],
            recipient_email=bob.email, recipient_key_id="dir-bob", recipient_key_epoch=1,
            recipient_public_bundle=bob.public_bundle,
            to_list=[bob.email], cc_list=[], subject=SUBJECT, body=BODY,
            attachments=[AttachmentData("synthetic.bin", "application/octet-stream", attachment)],
        )

    result: dict[str, Any] = {"attachment_bytes": size, "plaintext_mime_bytes": len(plain), "repeats": repeats}
    try:
        protect_t, protect_peak, protected = _time(protect, repeats)
    except Exception as exc:  # noqa: BLE001 - record the failure, it is a benchmark finding
        result["error"] = f"protect_mime failed: {type(exc).__name__}: {exc}"
        return result
    wire = protected.mime_message.as_bytes()
    env_bytes = extract_envelope_bytes_from_mime(protected.mime_message)
    sender_record = {"id": "dir-alice", "email": alice.email, "key_epoch": 1, "status": "active",
                     "public_bundle": alice.public_bundle}

    def open_() -> Any:
        return verify_and_open(
            provider=provider, envelope_bytes=env_bytes, expected_recipient_email=bob.email,
            recipient_keys_by_epoch={1: bob.private_keys}, sender_bundle_record=sender_record,
            replay_cache=None, enforce_replay=False,
        )

    open_t, open_peak, opened = _time(open_, repeats)
    intact = opened.attachments and opened.attachments[0].data == attachment

    env = json.loads(env_bytes.decode("utf-8"))
    inner_len = len(envelope_module._build_inner_mime(  # noqa: SLF001 - size of what AEAD protects
        sender_email=alice.email, to_list=[bob.email], cc_list=[], recipient_email=bob.email,
        subject=SUBJECT, body=BODY,
        attachments=[AttachmentData("synthetic.bin", "application/octet-stream", attachment)],
    ))
    inner = os.urandom(inner_len)

    def encaps() -> Any:
        return provider.encapsulate_hybrid(
            recipient_ml_kem_pk_b64=bob.public_bundle["ml_kem_768_pk"],
            recipient_x25519_pk_b64=bob.public_bundle["x25519_pk"],
        )

    encaps_t, _p, (eph_b64, kem_ct_b64, cek) = _time(encaps, repeats)
    decaps_t, _p, _ = _time(lambda: provider.decapsulate_hybrid(
        recipient_ml_kem_sk_b64=bob.private_keys["ml_kem_768_sk"],
        recipient_x25519_sk_b64=bob.private_keys["x25519_sk"],
        ephemeral_x25519_pk_b64=eph_b64,
        ml_kem_ct_b64=kem_ct_b64,
    ), repeats)
    aead_enc_t, _p, (nonce_b64, ct_b64) = _time(lambda: provider.aead_encrypt(key=cek, plaintext=inner, aad=b"bench"), repeats)
    aead_dec_t, _p, _ = _time(lambda: provider.aead_decrypt(key=cek, nonce_b64=nonce_b64, ciphertext_b64=ct_b64, aad=b"bench"), repeats)
    transcript = os.urandom(512)
    sign_t, _p, sig = _time(lambda: provider.sign(ml_dsa_sk_b64=alice.private_keys["ml_dsa_65_sk"], message=transcript), repeats)
    verify_t, _p, _ = _time(lambda: provider.verify(ml_dsa_pk_b64=alice.public_bundle["ml_dsa_65_pk"], message=transcript, signature_b64=sig), repeats)

    result.update({
        "protect_mime": protect_t,
        "verify_and_open": open_t,
        "roundtrip_intact": bool(intact),
        "primitives": {
            "hybrid_encapsulate": encaps_t,
            "hybrid_decapsulate": decaps_t,
            "aead_encrypt_inner_mime": aead_enc_t,
            "aead_decrypt_inner_mime": aead_dec_t,
            "ml_dsa_65_sign_512B": sign_t,
            "ml_dsa_65_verify_512B": verify_t,
        },
        "bytes": {
            "plaintext_mime": len(plain),
            "inner_mime": inner_len,
            "envelope_json": len(env_bytes),
            "outer_wire_mime": len(wire),
            "fixed_crypto_fields": {
                "ml_kem_ct_b64": len(env["ml_kem_ct"]),
                "ephemeral_x25519_b64": len(env["ephemeral_x25519_pk"]),
                "signature_b64": len(env["signature"]),
            },
            "wire_over_plaintext_ratio": round(len(wire) / len(plain), 4),
            "wire_minus_plaintext": len(wire) - len(plain),
        },
        "limits": {
            "max_envelope_bytes": envelope_module.MAX_ENVELOPE_BYTES,
            "envelope_fits": len(env_bytes) <= envelope_module.MAX_ENVELOPE_BYTES,
            "postfix_message_size_limit": POSTFIX_LIMIT,
            "wire_fits_postfix": len(wire) <= POSTFIX_LIMIT,
        },
        "peak_python_heap_bytes": {"protect_mime": protect_peak, "verify_and_open": open_peak},
        "classical_app_layer_baseline": _classical_baseline(inner, repeats),
    })
    return result


def environment(provider: LibOqsProvider) -> dict[str, Any]:
    import cryptography

    info: dict[str, Any] = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "cryptography": cryptography.__version__,
        "provider_capabilities": provider.capabilities(),
        "note": "tracemalloc sees Python allocations only; liboqs native memory is not included.",
    }
    try:
        import oqs

        info["liboqs"] = oqs.oqs_version()
        info["liboqs_python"] = getattr(oqs, "oqs_python_version", lambda: None)()
    except Exception:  # noqa: BLE001
        info["liboqs"] = "unknown"
    return info


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("crypto_mail.json"))
    parser.add_argument("--seed", type=int, default=20261218)
    parser.add_argument("--sizes", default=",".join(SIZES))
    parser.add_argument("--repeat-scale", type=float, default=1.0)
    args = parser.parse_args(argv)

    provider = LibOqsProvider()
    alice = provider.generate_identity(email="alice@cipheriq.test")
    bob = provider.generate_identity(email="bob@cipheriq.test")
    results = {
        "format": "cipheriq-crypto-mail-bench/1",
        "profile": "HYBRID_PQC_V1",
        "seed": args.seed,
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": environment(provider),
        "sizes": {},
    }
    for label in args.sizes.split(","):
        label = label.strip()
        repeats = max(2, int(DEFAULT_REPEATS[label] * args.repeat_scale))
        print(f"[bench] {label} x{repeats} ...", flush=True)
        results["sizes"][label] = bench_size(provider, alice, bob, label, SIZES[label], repeats, args.seed)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"[bench] wrote {args.out}")
    for label, r in results["sizes"].items():
        if "error" in r:
            print(f"  {label}: {r['error']}")
            continue
        print(f"  {label}: protect p50 {r['protect_mime']['p50_ms']} ms, open p50 {r['verify_and_open']['p50_ms']} ms, "
              f"wire x{r['bytes']['wire_over_plaintext_ratio']}, fits postfix={r['limits']['wire_fits_postfix']}")


if __name__ == "__main__":
    main()
