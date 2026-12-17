"""Hybrid GraphRAG retrieval (full-text + vector + bounded Cypher) and typed gateway."""

from __future__ import annotations

import re
from typing import Any
from uuid import UUID

from app.core.errors import AppError
from app.knowledge.embeddings import EmbeddingProvider, get_embedding_provider
from app.knowledge.store import SUPPORTED_TEMPLATES, GraphStore

_EXACT_ID_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bFIPS[- ]?(\d{3})\b", re.IGNORECASE),
    re.compile(r"\bRFC[- ]?(\d{4})\b", re.IGNORECASE),
    re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE),
    re.compile(r"\bML-(?:KEM|DSA)-\d{2,4}\b", re.IGNORECASE),
    re.compile(r"\b(X25519|AES-256-GCM|RSA-2048|ECDHE-P256|STARTTLS|HNDL)\b", re.IGNORECASE),
)

_CYPHER_INJECTION_RE = re.compile(
    r"(;|//|\bDETACH\s+DELETE\b|\bDROP\s+|\bCALL\s+db\.|\bLOAD\s+CSV\b)",
    re.IGNORECASE,
)


def _extract_exact_identifiers(query: str) -> list[str]:
    found: list[str] = []
    for pat in _EXACT_ID_PATTERNS:
        for match in pat.finditer(query):
            raw = match.group(0).upper().replace(" ", "-")
            if raw.startswith("FIPS-") and not raw.startswith("NIST-"):
                found.append(f"NIST-{raw}")
            found.append(raw)
    return list(dict.fromkeys(found))


def _sanitize_template_params(params: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, value in params.items():
        if key == "tenant_id":
            raise AppError(
                status_code=422,
                code="GRAPH_TEMPLATE_PARAM_FORBIDDEN",
                message="tenant_id is derived from the authenticated token and cannot be supplied",
            )
        if isinstance(value, str) and _CYPHER_INJECTION_RE.search(value):
            raise AppError(
                status_code=422,
                code="INVALID_GRAPH_PARAMS",
                message=f"Disallowed characters in parameter '{key}'",
            )
        cleaned[key] = value
    return cleaned


def _collect_evidence_refs(nodes: list[dict[str, Any]]) -> list[str]:
    refs: list[str] = []
    for node in nodes:
        labels = set(node.get("labels", []))
        props = node.get("properties", {})
        if "Evidence" in labels:
            sha = props.get("sha256")
            eid = props.get("id")
            if sha:
                refs.append(f"evidence:{eid}:sha256:{sha}")
            elif eid:
                refs.append(f"evidence:{eid}")
        elif "Document" in labels and props.get("doc_id"):
            refs.append(f"doc:{props['doc_id']}@{props.get('edition', 'v1')}")
        elif "Standard" in labels and props.get("canonical_id"):
            refs.append(f"standard:{props['canonical_id']}")
        elif "Finding" in labels and props.get("id"):
            refs.append(f"finding:{props['id']}")
    return list(dict.fromkeys(refs))


class HybridGraphRAGService:
    """Tenant-scoped Neo4j hybrid retrieval service implementing GraphRAGService."""

    def __init__(
        self,
        store: GraphStore,
        *,
        embedder: EmbeddingProvider | None = None,
    ) -> None:
        self._store = store
        self._embedder = embedder or get_embedding_provider()

    def run_template_query(
        self,
        *,
        tenant_id: UUID,
        template_id: str,
        params: dict[str, Any],
        max_depth: int = 3,
    ) -> dict[str, Any]:
        """Execute one of the pre-approved parameterized Cypher templates with tenant scope."""
        if template_id not in SUPPORTED_TEMPLATES:
            raise AppError(
                status_code=400,
                code="UNKNOWN_GRAPH_TEMPLATE",
                message=f"Graph query template '{template_id}' is not allowlisted",
            )
        safe_params = _sanitize_template_params(params)
        depth = max(1, min(3, int(max_depth)))
        raw_limit = safe_params.get("limit", 50)
        try:
            limit = max(1, min(100, int(raw_limit)))
        except (TypeError, ValueError) as exc:
            raise AppError(
                status_code=422,
                code="INVALID_GRAPH_PARAMS",
                message="Parameter 'limit' must be an integer",
            ) from exc

        nodes, edges = self._store.run_named_template(
            tenant_id=str(tenant_id),
            template_id=template_id,
            params=safe_params,
            max_depth=depth,
            limit=limit,
        )
        return {
            "nodes": nodes,
            "edges": edges,
            "evidence_refs": _collect_evidence_refs(nodes),
        }

    def search_knowledge(
        self,
        *,
        tenant_id: UUID,
        query: str,
        filters: dict[str, Any] | None = None,
        top_k: int = 5,
    ) -> dict[str, Any]:
        """Run hybrid full-text + vector + bounded graph search with RRF fusion."""
        k = max(1, min(20, int(top_k)))
        candidate_k = min(40, k * 3)
        exact_ids = _extract_exact_identifiers(query)

        ft_chunks = self._store.fulltext_chunks(query=query, top_k=candidate_k)
        query_vec = self._embedder.embed_text(query)
        vec_chunks = self._store.vector_chunks(embedding=query_vec, top_k=candidate_k)
        ft_entities = self._store.fulltext_entities(query=query, top_k=candidate_k)

        # Reciprocal Rank Fusion (RRF, k=60)
        rrf_k = 60.0
        chunk_scores: dict[str, float] = {}
        chunk_nodes: dict[str, dict[str, Any]] = {}

        for rank, (node, _score) in enumerate(ft_chunks, start=1):
            cid = str(node["properties"].get("chunk_id") or node["id"])
            chunk_nodes[cid] = node
            chunk_scores[cid] = chunk_scores.get(cid, 0.0) + 1.0 / (rrf_k + rank)

        for rank, (node, _score) in enumerate(vec_chunks, start=1):
            cid = str(node["properties"].get("chunk_id") or node["id"])
            chunk_nodes[cid] = node
            chunk_scores[cid] = chunk_scores.get(cid, 0.0) + 1.0 / (rrf_k + rank)

        # Exact identifier bonus + approved filter enforcement
        active_filters = filters or {}
        filter_publisher = str(active_filters.get("publisher") or "").strip().lower()
        filter_doc_id = str(active_filters.get("doc_id") or "").strip().lower()
        filter_standard = str(active_filters.get("standard_id") or "").strip().lower()

        filtered_items: list[tuple[str, float, dict[str, Any]]] = []
        for cid, base_score in chunk_scores.items():
            node = chunk_nodes[cid]
            props = node["properties"]
            doc_id = str(props.get("doc_id", ""))
            publisher = str(props.get("publisher", ""))

            if filter_publisher and publisher.lower() != filter_publisher:
                continue
            if filter_doc_id and doc_id.lower() != filter_doc_id:
                continue
            if filter_standard and filter_standard not in doc_id.lower():
                continue

            boost = 0.0
            kw_text = " ".join(str(x) for x in props.get("keywords", []))
            haystack = f"{doc_id} {props.get('section', '')} {kw_text}".upper()
            for eid in exact_ids:
                if eid in haystack:
                    boost += 0.04
            filtered_items.append((cid, base_score + boost, node))

        filtered_items.sort(key=lambda item: (-item[1], item[0]))
        top_chunks = filtered_items[:k]

        citations: list[dict[str, Any]] = []
        seed_keys: list[tuple[str, str, str]] = []
        for _cid, score, node in top_chunks:
            props = node["properties"]
            doc_id = str(props.get("doc_id", ""))
            text = str(props.get("text", ""))
            citations.append(
                {
                    "doc_id": doc_id,
                    "title": str(props.get("title", doc_id)),
                    "section": props.get("section"),
                    "score": round(score, 6),
                    "excerpt": text[:320],
                }
            )
            if doc_id:
                seed_keys.append(("Document", "doc_id", doc_id))

        # Add matched entities & exact IDs as graph traversal seeds
        for ent_node, _score in ft_entities[:k]:
            lbls = ent_node.get("labels", [])
            cid = ent_node.get("properties", {}).get("canonical_id")
            if lbls and cid:
                seed_keys.append((lbls[0], "canonical_id", str(cid)))

        for eid in exact_ids:
            for lbl in ("Standard", "CryptoAlgorithm", "Vulnerability", "Threat", "Remediation"):
                if self._store.get_node(label=lbl, key_field="canonical_id", key_value=eid):
                    seed_keys.append((lbl, "canonical_id", eid))

        nodes, edges = self._store.expand_neighborhood(
            seed_keys=seed_keys,
            tenant_id=str(tenant_id),
            max_depth=2,
            limit=30,
        )
        return {
            "citations": citations,
            "subgraph": {
                "nodes": nodes,
                "edges": edges,
                "evidence_refs": _collect_evidence_refs(nodes),
            },
        }
