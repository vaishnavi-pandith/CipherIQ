# ADR-006: Modular monolith plus separate endpoint

Date: 2026-12-17 | Status: Proposed baseline

## Context

Reduce distributed complexity while protecting private data.

## Decision

FastAPI modular service, workers/projector, separately deployable endpoint and isolated lab; Docker Compose.

## Consequences and alternatives

Scale separately when needed; central service never handles plaintext/private keys.

Revisit by recording a new ADR rather than silently editing this decision. See [open questions](../planning/open-questions.md).
