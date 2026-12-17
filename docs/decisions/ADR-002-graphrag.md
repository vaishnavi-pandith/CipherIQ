# ADR-002: Neo4j hybrid GraphRAG instead of standalone vector DB

Date: 2026-12-17 | Status: Proposed baseline

## Context

Infrastructure dependency and security knowledge require multi-hop retrieval.

## Decision

Neo4j with native vector/full-text indexes, typed Cypher and curated graph; remove pgvector requirement.

## Consequences and alternatives

More ingestion and sync complexity; benchmark against vector-only and validate tenant filtering.

Revisit by recording a new ADR rather than silently editing this decision. See [open questions](../planning/open-questions.md).
