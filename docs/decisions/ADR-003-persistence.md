# ADR-003: PostgreSQL authority and derived graph

Date: 2026-12-17 | Status: Proposed baseline

## Context

Avoid conflicting sources of operational truth.

## Decision

SQL + transactional outbox; idempotent graph projection; Redis transient; object store evidence.

## Consequences and alternatives

Eventual consistency visible; stale graph cannot authorize action; rebuild and reconcile.

Revisit by recording a new ADR rather than silently editing this decision. See [open questions](../planning/open-questions.md).
