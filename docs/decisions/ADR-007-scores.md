# ADR-007: Separate security dimensions and visibility

Date: 2026-12-17 | Status: Proposed baseline

## Context

PQC wrapper does not remediate weak TLS. Passive capture has limitations.

## Decision

Separate transport, content quantum, identity, integrity and key management; coverage/unknowns and critical override.

## Consequences and alternatives

No misleading single green score; more explicit evidence and UI.

Revisit by recording a new ADR rather than silently editing this decision. See [open questions](../planning/open-questions.md).
