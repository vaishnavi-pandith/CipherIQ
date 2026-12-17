# M05 — Endpoint post-quantum cryptographic engine

## Design status and required review

This is a protocol requirements specification, NOT a finalized interoperable wire standard or production implementation. liboqs/liboqs-python is a lab provider only. NIST standardization of individual primitives does not validate a custom envelope or hybrid construction. Select and review an appropriate hybrid construction, serialization and signature binding (ADR-004 gate), pin versions and generate independent test vectors before completing this module. Never improvise cryptographic concatenation or implement lattice math yourself.

## Profiles

| Profile | Requirements | Scope |
|---|---|---|
| HYBRID_PQC_V1 | ML-KEM-768 + ephemeral X25519 with reviewed combiner/KDF, AES-256-GCM, ML-DSA-65 | R1 mandatory, synthetic lab data |
| CLASSICAL_LEGACY | Existing approved transport/legacy mode, explicitly classified and allowed by policy | R1 compatibility only; never silently fallback |
| SIM_QKD_AES | Simulated ETSI QKD key service and authenticated symmetric encryption | R2 optional lab |
| SIM_QKD_OTP | Simulated key material at least payload length, used exactly once, authenticated separately | R2 optional lab; no claim of information-theoretic security from simulation |

FIPS 203 specifies ML-KEM, FIPS 204 specifies ML-DSA, FIPS 205 is relevant knowledge/optional signature support. AES-GCM encrypts message bytes; ML-KEM establishes secret, not direct bulk encryption. X25519 is classical. Use a reviewed hybrid combiner with context binding and domain separation, approved entropy, nonce uniqueness, authenticated encryption and verification. ML-DSA signature is not by itself proof of legal non-repudiation.

## Logical envelope contract (wire encoding TBD)

- Version and profile ID, message ID, sender and recipient key IDs and epochs, creation time, content type, protected metadata, recipient-specific key encapsulation records, ephemeral public material, nonce, authenticated ciphertext/tag, signature and signature profile. For multi-recipient mail, specify one content key and per-recipient wrapping under reviewed construction or separate protected envelopes; do not assume reuse is safe.
- Canonical serialization and exact authenticated/signed fields must be documented in protocol ADR; bind version, profile, recipients, sender, message ID and cryptographic material. Reject duplicate fields, ambiguity, unknown critical fields, unsupported profiles, size violations, invalid encodings and signature failure. Outer headers may differ in transit; define authenticated inner metadata explicitly.
- Protect raw inner MIME (body, subject where practical, attachments). Outer MIME media type candidate `application/x-cipheriq-envelope`, versioned, base64 as standard transport encoding. Routing metadata remains visible. The original proposal's `application/x-pqc-envelope` is an alternate name; choose before interop. Base64 is not encryption.

## Endpoint operations

Resolve authenticated active recipient bundle and compatible approved profile; generate fresh cryptographic context; encrypt and sign locally; submit protected MIME over required TLS. Receiver validates envelope bounds/version/profile, resolves trusted sender, authenticates envelope and replay state, decapsulates/decrypts and verifies AEAD; release plaintext only after all required checks. Persist replay ID atomically on successful authentication; define duplicate-delivery behaviour to avoid mail loss. No plaintext/key logs, no central decryption API. Zeroization is best-effort in high-level runtime; document memory limits. Keep local private key operations behind provider interface.

## Interface

`generate_identity`, `get_public_bundle`, `protect_mime`, `verify_and_open`, `rotate_key`, `revoke`, `capabilities`, `self_test`. All errors typed (`UNTRUSTED_KEY`, `UNSUPPORTED_PROFILE`, `AUTH_FAILED`, `REPLAY`, `KEY_UNAVAILABLE`, `INVALID_ENVELOPE`); avoid sensitive details externally. Tests: known-answer vectors for primitives and independent envelope tests; corrupted/truncated envelope, modified metadata, wrong key, nonce/replay, unsupported profile, revoked sender, multi-recipient routing and attachment size benchmarks. Never mark hybrid verified solely because ML-KEM-only code runs.
