# ADR-004: Endpoint hybrid PQC with provider abstraction

Date: 2026-12-17 | Status: Proposed; protocol review blocking

## Context

Content security must remain independent of existing provider and transport.

## Decision

Use ML-KEM-768/X25519, AES-256-GCM, ML-DSA-65 target; choose reviewed combiner/wire protocol and test vectors before sign-off. liboqs lab only.

## Consequences and alternatives

No production claims, no self-designed protocol; key trust and review required.

Revisit by recording a new ADR rather than silently editing this decision. See [open questions](../planning/open-questions.md).
