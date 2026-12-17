"""Graph storage abstraction supporting Neo4j 5 (live) and InMemoryGraphStore (unit tests)."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Protocol

from app.core.config import get_settings
from app.core.errors import AppError
from app.integrations.neo4j_client import Neo4jClient, get_neo4j_client
from app.knowledge.embeddings import cosine_similarity
from app.knowledge.ontology import (
    ALLOWED_NODE_LABELS,
    ALLOWED_RELATIONSHIPS,
    PUBLIC_LABELS,
    TENANT_SCOPED_LABELS,
)

SUPPORTED_TEMPLATES: frozenset[str] = frozenset(
    {
        # Frozen Sprint 1 API contract templates (contracts/openapi.json)
        "asset_exposure_paths",
        "session_crypto_profile",
        "algorithm_standards",
        "affected_assets_by_algorithm",
        "finding_evidence",
        # Extended internal / Sprint 2 agent tool templates
        "exposure_overview",
        "find_affected_assets",
        "get_asset_dependencies",
        "get_session_crypto_profile",
        "find_applicable_standards",
        "find_remediation_paths",
        "get_evidence_subgraph",
        "find_related_vulnerabilities",
        "check_recipient_compatibility",
        "compare_security_snapshots",
    }
)

_TOKEN_RE = re.compile(r"[a-z0-9]+(?:[-_.][a-z0-9]+)*")
_LUCENE_ESCAPE_RE = re.compile(r'([+\-&|!(){}\[\]^"~*?:\\/])')


def _escape_lucene(query: str) -> str:
    """Escape Lucene special characters before querying Neo4j full-text indexes."""
    return _LUCENE_ESCAPE_RE.sub(r"\\\1", query.strip())


def tenant_node_key(tenant_id: str, label: str, entity_id: str) -> str:
    """Build deterministic composite key isolating tenant nodes from each other."""
    return f"{tenant_id}:{label}:{entity_id}"


def _assert_safe_label(label: str) -> str:
    if label not in ALLOWED_NODE_LABELS:
        raise ValueError(f"Disallowed node label: {label}")
    return label


def _assert_safe_rel(rel_type: str) -> str:
    if rel_type not in ALLOWED_RELATIONSHIPS:
        raise ValueError(f"Disallowed relationship type: {rel_type}")
    return rel_type


def _assert_safe_key_field(key_field: str) -> str:
    if key_field not in {"canonical_id", "node_key", "doc_id", "chunk_id"}:
        raise ValueError(f"Disallowed key field: {key_field}")
    return key_field


def _serialize_node(
    node_id: str,
    labels: list[str],
    props: dict[str, Any],
) -> dict[str, Any]:
    clean_props = {k: v for k, v in props.items() if k != "embedding"}
    return {
        "id": node_id,
        "labels": sorted(set(labels)),
        "properties": clean_props,
    }


def _fulltext_score(query: str, text_fields: list[str]) -> float:
    q_tokens = set(_TOKEN_RE.findall(query.lower()))
    if not q_tokens:
        return 0.0
    haystack = " ".join(f for f in text_fields if f).lower()
    h_tokens = set(_TOKEN_RE.findall(haystack))
    exact_hits = len(q_tokens & h_tokens)
    substring_hits = sum(1 for tok in q_tokens if tok in haystack)
    if exact_hits == 0 and substring_hits == 0:
        return 0.0
    return (exact_hits * 2.0 + substring_hits * 0.5) / max(len(q_tokens), 1)


class GraphStore(Protocol):
    """Unified graph persistence and retrieval interface."""

    def upsert_node(
        self,
        *,
        label: str,
        key_field: str,
        key_value: str,
        properties: dict[str, Any],
    ) -> None: ...

    def upsert_edge(
        self,
        *,
        src_label: str,
        src_key_field: str,
        src_key_value: str,
        rel_type: str,
        dst_label: str,
        dst_key_field: str,
        dst_key_value: str,
        properties: dict[str, Any] | None = None,
    ) -> None: ...

    def get_node(
        self,
        *,
        label: str,
        key_field: str,
        key_value: str,
    ) -> dict[str, Any] | None: ...

    def delete_tenant_subgraph(self, *, tenant_id: str) -> int: ...

    def delete_tenant_node(self, *, tenant_id: str, label: str, entity_id: str) -> int: ...

    def fulltext_chunks(self, *, query: str, top_k: int) -> list[tuple[dict[str, Any], float]]: ...

    def vector_chunks(
        self,
        *,
        embedding: list[float],
        top_k: int,
    ) -> list[tuple[dict[str, Any], float]]: ...

    def fulltext_entities(
        self,
        *,
        query: str,
        top_k: int,
    ) -> list[tuple[dict[str, Any], float]]: ...

    def expand_neighborhood(
        self,
        *,
        seed_keys: list[tuple[str, str, str]],
        tenant_id: str,
        max_depth: int,
        limit: int,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]: ...

    def run_named_template(
        self,
        *,
        tenant_id: str,
        template_id: str,
        params: dict[str, Any],
        max_depth: int,
        limit: int,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]: ...


@dataclass
class InMemoryGraphStore:
    """Faithful in-memory GraphStore implementing Neo4j tenant isolation & index semantics."""

    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    node_labels: dict[str, set[str]] = field(default_factory=dict)
    edges: dict[tuple[str, str, str], dict[str, Any]] = field(default_factory=dict)

    @staticmethod
    def _internal_id(label: str, key_field: str, key_value: str) -> str:
        # Public entities share canonical_id across standard documents; tenant nodes include tenant_id in node_key.
        if key_field == "node_key":
            return key_value
        return f"{label}:{key_value}"

    def _is_visible(self, internal_id: str, tenant_id: str) -> bool:
        labels = self.node_labels.get(internal_id, set())
        props = self.nodes.get(internal_id, {})
        if labels & TENANT_SCOPED_LABELS:
            return str(props.get("tenant_id", "")) == tenant_id
        return bool(labels & PUBLIC_LABELS)

    def upsert_node(
        self,
        *,
        label: str,
        key_field: str,
        key_value: str,
        properties: dict[str, Any],
    ) -> None:
        safe_label = _assert_safe_label(label)
        safe_field = _assert_safe_key_field(key_field)
        nid = self._internal_id(safe_label, safe_field, key_value)
        existing = self.nodes.get(nid, {})
        merged = {**existing, **properties, safe_field: key_value}
        self.nodes[nid] = merged
        self.node_labels.setdefault(nid, set()).add(safe_label)

    def upsert_edge(
        self,
        *,
        src_label: str,
        src_key_field: str,
        src_key_value: str,
        rel_type: str,
        dst_label: str,
        dst_key_field: str,
        dst_key_value: str,
        properties: dict[str, Any] | None = None,
    ) -> None:
        s_lbl = _assert_safe_label(src_label)
        d_lbl = _assert_safe_label(dst_label)
        s_kf = _assert_safe_key_field(src_key_field)
        d_kf = _assert_safe_key_field(dst_key_field)
        safe_rel = _assert_safe_rel(rel_type)

        src_id = self._internal_id(s_lbl, s_kf, src_key_value)
        dst_id = self._internal_id(d_lbl, d_kf, dst_key_value)
        if src_id not in self.nodes:
            self.upsert_node(
                label=s_lbl,
                key_field=s_kf,
                key_value=src_key_value,
                properties={s_kf: src_key_value},
            )
        if dst_id not in self.nodes:
            self.upsert_node(
                label=d_lbl,
                key_field=d_kf,
                key_value=dst_key_value,
                properties={d_kf: dst_key_value},
            )
        edge_key = (src_id, safe_rel, dst_id)
        existing = self.edges.get(edge_key, {})
        self.edges[edge_key] = {**existing, **(properties or {})}

    def get_node(
        self,
        *,
        label: str,
        key_field: str,
        key_value: str,
    ) -> dict[str, Any] | None:
        safe_label = _assert_safe_label(label)
        safe_field = _assert_safe_key_field(key_field)
        nid = self._internal_id(safe_label, safe_field, key_value)
        if nid not in self.nodes or safe_label not in self.node_labels.get(nid, set()):
            return None
        return _serialize_node(nid, list(self.node_labels[nid]), self.nodes[nid])

    def delete_tenant_subgraph(self, *, tenant_id: str) -> int:
        to_delete = [
            nid
            for nid, props in self.nodes.items()
            if (self.node_labels.get(nid, set()) & TENANT_SCOPED_LABELS)
            and str(props.get("tenant_id", "")) == tenant_id
        ]
        for nid in to_delete:
            self.nodes.pop(nid, None)
            self.node_labels.pop(nid, None)
        edge_keys = [
            k for k in self.edges if k[0] in to_delete or k[2] in to_delete
        ]
        for ek in edge_keys:
            self.edges.pop(ek, None)
        return len(to_delete)

    def delete_tenant_node(self, *, tenant_id: str, label: str, entity_id: str) -> int:
        safe_label = _assert_safe_label(label)
        nid = tenant_node_key(tenant_id, safe_label, entity_id)
        if nid not in self.nodes:
            return 0
        self.nodes.pop(nid, None)
        self.node_labels.pop(nid, None)
        for ek in [k for k in self.edges if k[0] == nid or k[2] == nid]:
            self.edges.pop(ek, None)
        return 1

    def fulltext_chunks(self, *, query: str, top_k: int) -> list[tuple[dict[str, Any], float]]:
        scored: list[tuple[dict[str, Any], float]] = []
        for nid, labels in self.node_labels.items():
            if "Chunk" not in labels:
                continue
            props = self.nodes[nid]
            keywords = props.get("keywords", [])
            kw_str = " ".join(keywords) if isinstance(keywords, list) else str(keywords)
            score = _fulltext_score(
                query,
                [
                    str(props.get("doc_id", "")),
                    str(props.get("title", "")),
                    str(props.get("section", "")),
                    str(props.get("text", "")),
                    kw_str,
                ],
            )
            if score > 0.0:
                scored.append((_serialize_node(nid, list(labels), props), score))
        scored.sort(key=lambda item: (-item[1], item[0]["id"]))
        return scored[:top_k]

    def vector_chunks(
        self,
        *,
        embedding: list[float],
        top_k: int,
    ) -> list[tuple[dict[str, Any], float]]:
        scored: list[tuple[dict[str, Any], float]] = []
        for nid, labels in self.node_labels.items():
            if "Chunk" not in labels:
                continue
            props = self.nodes[nid]
            chunk_vec = props.get("embedding")
            if not isinstance(chunk_vec, list):
                continue
            sim = cosine_similarity(embedding, chunk_vec)
            if sim > 0.0:
                scored.append((_serialize_node(nid, list(labels), props), sim))
        scored.sort(key=lambda item: (-item[1], item[0]["id"]))
        return scored[:top_k]

    def fulltext_entities(
        self,
        *,
        query: str,
        top_k: int,
    ) -> list[tuple[dict[str, Any], float]]:
        entity_labels = {
            "CryptoAlgorithm",
            "Standard",
            "Vulnerability",
            "Threat",
            "Remediation",
            "Protocol",
        }
        scored: list[tuple[dict[str, Any], float]] = []
        for nid, labels in self.node_labels.items():
            if not (labels & entity_labels):
                continue
            props = self.nodes[nid]
            score = _fulltext_score(
                query,
                [
                    str(props.get("canonical_id", "")),
                    str(props.get("name", "")),
                    str(props.get("description", "")),
                ],
            )
            if score > 0.0:
                scored.append((_serialize_node(nid, list(labels), props), score))
        scored.sort(key=lambda item: (-item[1], item[0]["id"]))
        return scored[:top_k]

    def expand_neighborhood(
        self,
        *,
        seed_keys: list[tuple[str, str, str]],
        tenant_id: str,
        max_depth: int,
        limit: int,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        visited_nodes: set[str] = set()
        queue: deque[tuple[str, int]] = deque()

        for label, key_field, key_value in seed_keys:
            nid = self._internal_id(label, key_field, key_value)
            if nid in self.nodes and self._is_visible(nid, tenant_id) and nid not in visited_nodes:
                visited_nodes.add(nid)
                queue.append((nid, 0))

        collected_edges: list[tuple[str, str, str]] = []
        seen_edges: set[tuple[str, str, str]] = set()

        while queue and len(visited_nodes) < limit:
            curr, depth = queue.popleft()
            if depth >= max_depth:
                continue
            for (src, rel, dst) in self.edges:
                neighbor = None
                if src == curr:
                    neighbor = dst
                elif dst == curr:
                    neighbor = src
                if neighbor is None or not self._is_visible(neighbor, tenant_id):
                    continue
                if (src, rel, dst) not in seen_edges:
                    seen_edges.add((src, rel, dst))
                    collected_edges.append((src, rel, dst))
                if neighbor not in visited_nodes and len(visited_nodes) < limit:
                    visited_nodes.add(neighbor)
                    queue.append((neighbor, depth + 1))

        out_nodes = [
            _serialize_node(nid, list(self.node_labels[nid]), self.nodes[nid])
            for nid in sorted(visited_nodes)
            if nid in self.nodes
        ]
        out_edges = [
            {
                "source": src,
                "target": dst,
                "relationship": rel,
                "properties": dict(self.edges[(src, rel, dst)]),
            }
            for (src, rel, dst) in collected_edges
            if src in visited_nodes and dst in visited_nodes
        ]
        return out_nodes, out_edges

    def run_named_template(
        self,
        *,
        tenant_id: str,
        template_id: str,
        params: dict[str, Any],
        max_depth: int,
        limit: int,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        if template_id not in SUPPORTED_TEMPLATES:
            raise ValueError(f"Unsupported template: {template_id}")

        seeds: list[tuple[str, str, str]] = []

        if template_id == "exposure_overview":
            for nid, labels in self.node_labels.items():
                if self._is_visible(nid, tenant_id) and (
                    "Asset" in labels or "Finding" in labels or "NetworkSession" in labels
                ):
                    seeds.append((next(iter(labels)), "node_key", nid))
        elif template_id in {"find_affected_assets", "affected_assets_by_algorithm"}:
            alg_id = str(params.get("algorithm_id") or "")
            proto_id = str(params.get("protocol_id") or "")
            if alg_id:
                seeds.append(("CryptoAlgorithm", "canonical_id", alg_id))
            if proto_id:
                seeds.append(("Protocol", "canonical_id", proto_id))
            if not seeds:
                for nid, labels in self.node_labels.items():
                    if "CryptoAlgorithm" in labels:
                        seeds.append(("CryptoAlgorithm", "canonical_id", self.nodes[nid]["canonical_id"]))
        elif template_id in {"get_asset_dependencies", "asset_exposure_paths"}:
            asset_id = str(params.get("asset_id") or "")
            if asset_id:
                seeds.append(("Asset", "node_key", tenant_node_key(tenant_id, "Asset", asset_id)))
            else:
                for nid, labels in self.node_labels.items():
                    if "Asset" in labels and self._is_visible(nid, tenant_id):
                        seeds.append(("Asset", "node_key", nid))
        elif template_id in {"get_session_crypto_profile", "session_crypto_profile"}:
            session_id = str(params.get("session_id") or "")
            if session_id:
                seeds.append(
                    ("NetworkSession", "node_key", tenant_node_key(tenant_id, "NetworkSession", session_id))
                )
        elif template_id in {"find_applicable_standards", "algorithm_standards"}:
            for key, label in (
                ("finding_id", "Finding"),
                ("algorithm_id", "CryptoAlgorithm"),
                ("standard_id", "Standard"),
            ):
                val = params.get(key)
                if val:
                    if label == "Finding":
                        seeds.append((label, "node_key", tenant_node_key(tenant_id, label, str(val))))
                    else:
                        seeds.append((label, "canonical_id", str(val)))
            if not seeds:
                for nid, labels in self.node_labels.items():
                    if "Standard" in labels:
                        seeds.append(("Standard", "canonical_id", self.nodes[nid]["canonical_id"]))
        elif template_id == "finding_evidence":
            finding_id = str(params.get("finding_id") or "")
            if finding_id:
                seeds.append(("Finding", "node_key", tenant_node_key(tenant_id, "Finding", finding_id)))
        elif template_id == "find_remediation_paths":
            if params.get("asset_id"):
                seeds.append(
                    ("Asset", "node_key", tenant_node_key(tenant_id, "Asset", str(params["asset_id"])))
                )
            elif params.get("finding_id"):
                seeds.append(
                    ("Finding", "node_key", tenant_node_key(tenant_id, "Finding", str(params["finding_id"])))
                )
            else:
                for nid, labels in self.node_labels.items():
                    if ("Finding" in labels and self._is_visible(nid, tenant_id)) or "Remediation" in labels:
                        kf = "node_key" if "Finding" in labels else "canonical_id"
                        kv = nid if kf == "node_key" else self.nodes[nid]["canonical_id"]
                        seeds.append((next(iter(labels)), kf, kv))
        elif template_id == "get_evidence_subgraph":
            ev_id = str(params.get("evidence_id") or "")
            if ev_id:
                seeds.append(("Evidence", "node_key", tenant_node_key(tenant_id, "Evidence", ev_id)))
            else:
                for nid, labels in self.node_labels.items():
                    if "Evidence" in labels and self._is_visible(nid, tenant_id):
                        seeds.append(("Evidence", "node_key", nid))
        elif template_id == "find_related_vulnerabilities":
            if params.get("algorithm_id"):
                seeds.append(("CryptoAlgorithm", "canonical_id", str(params["algorithm_id"])))
            if params.get("vulnerability_id"):
                seeds.append(("Vulnerability", "canonical_id", str(params["vulnerability_id"])))
            if params.get("threat_id"):
                seeds.append(("Threat", "canonical_id", str(params["threat_id"])))
            if not seeds:
                for nid, labels in self.node_labels.items():
                    if labels & {"Vulnerability", "Threat"}:
                        lbl = next(iter(labels & {"Vulnerability", "Threat"}))
                        seeds.append((lbl, "canonical_id", self.nodes[nid]["canonical_id"]))
        elif template_id == "check_recipient_compatibility":
            email = str(params.get("email") or "").strip().lower()
            for nid, labels in self.node_labels.items():
                if (
                    "Identity" in labels
                    and self._is_visible(nid, tenant_id)
                    and (not email or str(self.nodes[nid].get("email", "")).lower() == email)
                ):
                    seeds.append(("Identity", "node_key", nid))
        elif template_id == "compare_security_snapshots":
            for nid, labels in self.node_labels.items():
                if self._is_visible(nid, tenant_id) and (
                    labels & {"Asset", "Finding", "SecurityPolicy", "Identity"}
                ):
                    seeds.append((next(iter(labels)), "node_key", nid))

        return self.expand_neighborhood(
            seed_keys=seeds,
            tenant_id=tenant_id,
            max_depth=max_depth,
            limit=limit,
        )


class Neo4jGraphStore:
    """Live Neo4j 5 implementation of GraphStore using parameterized Cypher."""

    def __init__(self, client: Neo4jClient) -> None:
        self._client = client

    def upsert_node(
        self,
        *,
        label: str,
        key_field: str,
        key_value: str,
        properties: dict[str, Any],
    ) -> None:
        safe_label = _assert_safe_label(label)
        safe_field = _assert_safe_key_field(key_field)
        clean_props = {k: v for k, v in properties.items() if k != safe_field}
        cypher = (
            f"MERGE (n:{safe_label} {{{safe_field}: $key_value}}) "
            "SET n += $props"
        )
        self._client.execute_write(
            cypher,
            {"key_value": key_value, "props": clean_props},
        )

    def upsert_edge(
        self,
        *,
        src_label: str,
        src_key_field: str,
        src_key_value: str,
        rel_type: str,
        dst_label: str,
        dst_key_field: str,
        dst_key_value: str,
        properties: dict[str, Any] | None = None,
    ) -> None:
        s_lbl = _assert_safe_label(src_label)
        d_lbl = _assert_safe_label(dst_label)
        s_kf = _assert_safe_key_field(src_key_field)
        d_kf = _assert_safe_key_field(dst_key_field)
        safe_rel = _assert_safe_rel(rel_type)
        cypher = (
            f"MERGE (a:{s_lbl} {{{s_kf}: $src_val}}) "
            f"MERGE (b:{d_lbl} {{{d_kf}: $dst_val}}) "
            f"MERGE (a)-[r:{safe_rel}]->(b) "
            "SET r += $props"
        )
        self._client.execute_write(
            cypher,
            {
                "src_val": src_key_value,
                "dst_val": dst_key_value,
                "props": properties or {},
            },
        )

    def get_node(
        self,
        *,
        label: str,
        key_field: str,
        key_value: str,
    ) -> dict[str, Any] | None:
        safe_label = _assert_safe_label(label)
        safe_field = _assert_safe_key_field(key_field)
        rows = self._client.execute_read(
            f"MATCH (n:{safe_label} {{{safe_field}: $key_value}}) "
            "RETURN elementId(n) AS eid, labels(n) AS labels, properties(n) AS props LIMIT 1",
            {"key_value": key_value},
        )
        if not rows:
            return None
        row = rows[0]
        return _serialize_node(str(row["eid"]), list(row["labels"]), dict(row["props"]))

    def delete_tenant_subgraph(self, *, tenant_id: str) -> int:
        rows = self._client.execute_write(
            "MATCH (n {tenant_id: $tenant_id}) DETACH DELETE n RETURN count(n) AS deleted",
            {"tenant_id": tenant_id},
        )
        return int(rows[0]["deleted"]) if rows else 0

    def delete_tenant_node(self, *, tenant_id: str, label: str, entity_id: str) -> int:
        safe_label = _assert_safe_label(label)
        node_key = tenant_node_key(tenant_id, safe_label, entity_id)
        rows = self._client.execute_write(
            f"MATCH (n:{safe_label} {{node_key: $node_key, tenant_id: $tenant_id}}) "
            "DETACH DELETE n RETURN count(n) AS deleted",
            {"node_key": node_key, "tenant_id": tenant_id},
        )
        return int(rows[0]["deleted"]) if rows else 0

    def fulltext_chunks(self, *, query: str, top_k: int) -> list[tuple[dict[str, Any], float]]:
        safe_q = _escape_lucene(query)
        if not safe_q:
            return []
        rows = self._client.execute_read(
            "CALL db.index.fulltext.queryNodes('kb_chunk_fulltext', $q, {limit: $top_k}) "
            "YIELD node, score "
            "RETURN elementId(node) AS eid, labels(node) AS labels, properties(node) AS props, score",
            {"q": safe_q, "top_k": top_k},
        )
        return [
            (_serialize_node(str(r["eid"]), list(r["labels"]), dict(r["props"])), float(r["score"]))
            for r in rows
        ]

    def vector_chunks(
        self,
        *,
        embedding: list[float],
        top_k: int,
    ) -> list[tuple[dict[str, Any], float]]:
        rows = self._client.execute_read(
            "CALL db.index.vector.queryNodes('kb_chunk_embedding', $top_k, $embedding) "
            "YIELD node, score "
            "RETURN elementId(node) AS eid, labels(node) AS labels, properties(node) AS props, score",
            {"top_k": top_k, "embedding": embedding},
        )
        return [
            (_serialize_node(str(r["eid"]), list(r["labels"]), dict(r["props"])), float(r["score"]))
            for r in rows
        ]

    def fulltext_entities(
        self,
        *,
        query: str,
        top_k: int,
    ) -> list[tuple[dict[str, Any], float]]:
        safe_q = _escape_lucene(query)
        if not safe_q:
            return []
        rows = self._client.execute_read(
            "CALL db.index.fulltext.queryNodes('kb_entity_fulltext', $q, {limit: $top_k}) "
            "YIELD node, score "
            "RETURN elementId(node) AS eid, labels(node) AS labels, properties(node) AS props, score",
            {"q": safe_q, "top_k": top_k},
        )
        return [
            (_serialize_node(str(r["eid"]), list(r["labels"]), dict(r["props"])), float(r["score"]))
            for r in rows
        ]

    def _collect_paths(
        self,
        cypher: str,
        params: dict[str, Any],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        rows = self._client.execute_read(cypher, params)
        nodes_by_id: dict[str, dict[str, Any]] = {}
        edges_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
        for row in rows:
            for node in row.get("nodes", []):
                nid = str(node["id"])
                nodes_by_id[nid] = _serialize_node(nid, list(node["labels"]), dict(node["props"]))
            for edge in row.get("edges", []):
                ek = (str(edge["source"]), str(edge["relationship"]), str(edge["target"]))
                edges_by_key[ek] = {
                    "source": ek[0],
                    "target": ek[2],
                    "relationship": ek[1],
                    "properties": dict(edge.get("props", {})),
                }
        # Filter out dangling edges whose endpoint nodes were truncated by $limit
        valid_edges = [
            edge
            for (src, _rel, dst), edge in edges_by_key.items()
            if src in nodes_by_id and dst in nodes_by_id
        ]
        return list(nodes_by_id.values()), valid_edges

    def expand_neighborhood(
        self,
        *,
        seed_keys: list[tuple[str, str, str]],
        tenant_id: str,
        max_depth: int,
        limit: int,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        if not seed_keys:
            return [], []
        depth = max(1, min(3, max_depth))
        canonical_ids = [kv for (_, kf, kv) in seed_keys if kf == "canonical_id"]
        node_keys = [kv for (_, kf, kv) in seed_keys if kf == "node_key"]
        chunk_ids = [kv for (_, kf, kv) in seed_keys if kf == "chunk_id"]
        doc_ids = [kv for (_, kf, kv) in seed_keys if kf == "doc_id"]

        cypher = (
            "MATCH (s) "
            "WHERE (s.canonical_id IN $canonical_ids OR s.node_key IN $node_keys "
            "OR s.chunk_id IN $chunk_ids OR s.doc_id IN $doc_ids) "
            "AND (s.tenant_id IS NULL OR s.tenant_id = $tenant_id) "
            f"OPTIONAL MATCH p=(s)-[*1..{depth}]-(m) "
            "WHERE ALL(n IN nodes(p) WHERE n.tenant_id IS NULL OR n.tenant_id = $tenant_id) "
            "WITH collect(DISTINCT s) + collect(DISTINCT m) AS raw_nodes, "
            "collect(relationships(p)) AS rel_lists "
            "UNWIND raw_nodes AS rn "
            "WITH collect(DISTINCT rn) AS uniq_nodes, rel_lists "
            "WITH [n IN uniq_nodes WHERE n IS NOT NULL][0..$limit] AS picked_nodes, "
            "reduce(acc = [], rs IN rel_lists | acc + rs) AS all_rels "
            "RETURN [n IN picked_nodes | {id: elementId(n), labels: labels(n), props: properties(n)}] AS nodes, "
            "[r IN all_rels | {source: elementId(startNode(r)), target: elementId(endNode(r)), "
            "relationship: type(r), props: properties(r)}] AS edges"
        )
        return self._collect_paths(
            cypher,
            {
                "canonical_ids": canonical_ids,
                "node_keys": node_keys,
                "chunk_ids": chunk_ids,
                "doc_ids": doc_ids,
                "tenant_id": tenant_id,
                "limit": limit,
            },
        )

    def run_named_template(
        self,
        *,
        tenant_id: str,
        template_id: str,
        params: dict[str, Any],
        max_depth: int,
        limit: int,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        if template_id not in SUPPORTED_TEMPLATES:
            raise ValueError(f"Unsupported template: {template_id}")

        seeds: list[tuple[str, str, str]] = []
        if template_id == "exposure_overview":
            rows = self._client.execute_read(
                "MATCH (n {tenant_id: $tenant_id}) "
                "WHERE n:Asset OR n:Finding OR n:NetworkSession "
                "RETURN labels(n) AS labels, n.node_key AS nk LIMIT $limit",
                {"tenant_id": tenant_id, "limit": limit},
            )
            seeds = [(r["labels"][0], "node_key", r["nk"]) for r in rows if r.get("nk")]
        elif template_id in {"find_affected_assets", "affected_assets_by_algorithm"}:
            if params.get("algorithm_id"):
                seeds.append(("CryptoAlgorithm", "canonical_id", str(params["algorithm_id"])))
            if params.get("protocol_id"):
                seeds.append(("Protocol", "canonical_id", str(params["protocol_id"])))
        elif template_id in {"get_asset_dependencies", "asset_exposure_paths"}:
            if params.get("asset_id"):
                seeds.append(("Asset", "node_key", tenant_node_key(tenant_id, "Asset", str(params["asset_id"]))))
        elif template_id in {"get_session_crypto_profile", "session_crypto_profile"}:
            if params.get("session_id"):
                seeds.append(
                    ("NetworkSession", "node_key", tenant_node_key(tenant_id, "NetworkSession", str(params["session_id"])))
                )
        elif template_id in {"find_applicable_standards", "algorithm_standards"}:
            if params.get("finding_id"):
                seeds.append(("Finding", "node_key", tenant_node_key(tenant_id, "Finding", str(params["finding_id"]))))
            if params.get("algorithm_id"):
                seeds.append(("CryptoAlgorithm", "canonical_id", str(params["algorithm_id"])))
            if params.get("standard_id"):
                seeds.append(("Standard", "canonical_id", str(params["standard_id"])))
        elif template_id == "finding_evidence":
            if params.get("finding_id"):
                seeds.append(("Finding", "node_key", tenant_node_key(tenant_id, "Finding", str(params["finding_id"]))))
        elif template_id == "find_remediation_paths":
            if params.get("asset_id"):
                seeds.append(("Asset", "node_key", tenant_node_key(tenant_id, "Asset", str(params["asset_id"]))))
            elif params.get("finding_id"):
                seeds.append(("Finding", "node_key", tenant_node_key(tenant_id, "Finding", str(params["finding_id"]))))
        elif template_id == "get_evidence_subgraph":
            if params.get("evidence_id"):
                seeds.append(("Evidence", "node_key", tenant_node_key(tenant_id, "Evidence", str(params["evidence_id"]))))
        elif template_id == "find_related_vulnerabilities":
            if params.get("algorithm_id"):
                seeds.append(("CryptoAlgorithm", "canonical_id", str(params["algorithm_id"])))
            if params.get("vulnerability_id"):
                seeds.append(("Vulnerability", "canonical_id", str(params["vulnerability_id"])))
            if params.get("threat_id"):
                seeds.append(("Threat", "canonical_id", str(params["threat_id"])))
        elif template_id == "check_recipient_compatibility":
            rows = self._client.execute_read(
                "MATCH (n:Identity {tenant_id: $tenant_id}) "
                "WHERE ($email = '' OR toLower(n.email) = toLower($email)) "
                "RETURN n.node_key AS nk LIMIT $limit",
                {"tenant_id": tenant_id, "email": str(params.get("email") or ""), "limit": limit},
            )
            seeds = [("Identity", "node_key", r["nk"]) for r in rows if r.get("nk")]
        elif template_id == "compare_security_snapshots":
            rows = self._client.execute_read(
                "MATCH (n {tenant_id: $tenant_id}) "
                "WHERE n:Asset OR n:Finding OR n:SecurityPolicy OR n:Identity "
                "RETURN labels(n) AS labels, n.node_key AS nk LIMIT $limit",
                {"tenant_id": tenant_id, "limit": limit},
            )
            seeds = [(r["labels"][0], "node_key", r["nk"]) for r in rows if r.get("nk")]

        return self.expand_neighborhood(
            seed_keys=seeds,
            tenant_id=tenant_id,
            max_depth=max_depth,
            limit=limit,
        )


def get_graph_store() -> GraphStore:
    """FastAPI dependency returning Neo4jGraphStore, or empty InMemoryGraphStore in offline LAB_MODE."""
    client = get_neo4j_client()
    if client.verify_connectivity():
        return Neo4jGraphStore(client)
    if get_settings().lab_mode:
        return InMemoryGraphStore()
    raise AppError(
        status_code=503,
        code="GRAPH_UNAVAILABLE",
        message="Neo4j graph database is unreachable",
        retryable=True,
    )
