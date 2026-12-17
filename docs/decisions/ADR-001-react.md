# ADR-001: React + Vite instead of Next.js

Date: 2026-12-17 | Status: User-selected

## Context

A security dashboard is an authenticated SPA with a FastAPI backend; SSR is unnecessary.

## Decision

React/Vite/TypeScript, React Router and typed REST/WS; no Next.js.

## Consequences and alternatives

Simpler deployment; manage routing/auth client integration. Revisit only with a new user requirement.

Revisit by recording a new ADR rather than silently editing this decision. See [open questions](../planning/open-questions.md).
