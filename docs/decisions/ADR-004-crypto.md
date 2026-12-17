# ADR-004: Endpoint hybrid PQC with provider abstraction

Date: 2026-12-17 | Status: Accepted for Lab (Sprint 0 O1 lock)

## Context

Content security must remain independent of existing provider and transport.

## Decision

Use `HYBRID_PQC_V1` = `X25519` + `ML-KEM-768` → `HKDF-SHA256` (domain-separated context binding) → `AES-256-GCM` + `ML-DSA-65` over canonical JSON/CBOR MIME `application/x-cipheriq-envelope`; choose reviewed combiner/wire protocol and independent test vectors before sign-off. `liboqs` is for synthetic lab data only, behind a replaceable crypto provider abstraction.

## Consequences and alternatives

No production claims, no self-designed protocol; key trust and review required.

Revisit by recording a new ADR rather than silently editing this decision. See [open questions](../planning/open-questions.md).
