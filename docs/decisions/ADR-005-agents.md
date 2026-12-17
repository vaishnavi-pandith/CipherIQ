# ADR-005: Six LangGraph agents with external authorization

Date: 2026-12-17 | Status: Proposed baseline

## Context

Agentic planning is useful but untrusted model output cannot be authority.

## Decision

Typed tools, persisted supervisor, bounded execution, exact approval hash, independent verification.

## Consequences and alternatives

More explicit controls and audit; no arbitrary shell or Cypher; fail closed.

Revisit by recording a new ADR rather than silently editing this decision. See [open questions](../planning/open-questions.md).
