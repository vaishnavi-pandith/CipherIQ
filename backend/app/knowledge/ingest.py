"""Curated standards and advisory ingestion with SHA-256 verification and quarantine."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.integrations.neo4j_client import get_neo4j_client
from app.knowledge.embeddings import EmbeddingProvider, get_embedding_provider
from app.knowledge.ontology import (
    ALLOWED_NODE_LABELS,
    ALLOWED_RELATIONSHIPS,
    PUBLIC_LABELS,
    ensure_neo4j_schema,
)
from app.knowledge.store import GraphStore, Neo4jGraphStore

DEFAULT_KB_DIR = Path(__file__).resolve().parents[3] / "knowledge-base"


@dataclass
class IngestReport:
    """Summary of curated knowledge ingestion and quarantined items."""

    documents_ingested: int = 0
    chunks_ingested: int = 0
    entities_upserted: int = 0
    relations_upserted: int = 0
    quarantined_items: list[dict[str, str]] = field(default_factory=list)


def _quarantine(report: IngestReport, *, item_id: str, reason: str) -> None:
    report.quarantined_items.append({"item_id": item_id, "reason": reason})


def seed_knowledge_base(
    store: GraphStore,
    *,
    kb_dir: Path | None = None,
    embedder: EmbeddingProvider | None = None,
) -> IngestReport:
    """Validate manifest hashes, quarantine unreviewed/invalid claims, and upsert graph + embeddings."""
    base_dir = kb_dir or DEFAULT_KB_DIR
    manifest_path = base_dir / "manifests" / "sources.json"
    report = IngestReport()

    if not manifest_path.exists():
        _quarantine(report, item_id="manifests/sources.json", reason="Manifest file missing")
        return report

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    sources = manifest.get("sources", [])
    provider = embedder or get_embedding_provider()

    for source_entry in sources:
        rel_path = str(source_entry.get("path", ""))
        doc_id_expected = str(source_entry.get("doc_id", rel_path))
        expected_sha = str(source_entry.get("sha256", ""))
        file_path = (base_dir / rel_path).resolve()

        if not file_path.is_file() or base_dir.resolve() not in file_path.parents:
            _quarantine(report, item_id=doc_id_expected, reason="Missing or unsafe source path")
            continue

        raw_bytes = file_path.read_bytes()
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if expected_sha and actual_sha != expected_sha:
            _quarantine(
                report,
                item_id=doc_id_expected,
                reason=f"SHA-256 mismatch (expected {expected_sha}, got {actual_sha})",
            )
            continue

        doc: dict[str, Any] = json.loads(raw_bytes.decode("utf-8"))
        if doc.get("reviewed_status") != "approved" or source_entry.get("reviewed_status") != "approved":
            _quarantine(
                report,
                item_id=doc.get("doc_id", doc_id_expected),
                reason="Document is not approved for trusted knowledge graph ingestion",
            )
            continue

        doc_id = str(doc["doc_id"])
        store.upsert_node(
            label="Document",
            key_field="doc_id",
            key_value=doc_id,
            properties={
                "doc_id": doc_id,
                "title": doc["title"],
                "publisher": doc["publisher"],
                "edition": doc["edition"],
                "canonical_url": doc.get("canonical_url", ""),
                "license": doc.get("license", ""),
                "sha256": actual_sha,
                "reviewed_status": "approved",
                "namespace": "public",
                "extractor_version": "curated-v1",
            },
        )
        report.documents_ingested += 1

        # Upsert validated sections as embedded Chunk nodes
        sections = doc.get("sections", [])
        chunk_texts = [
            f"{doc['title']} | {sec['section']} | {sec['text']}" for sec in sections
        ]
        embeddings = provider.embed_batch(chunk_texts) if chunk_texts else []

        doc_chunk_ids: list[str] = []
        for idx, (sec, vec) in enumerate(zip(sections, embeddings, strict=True)):
            chunk_id = f"{doc_id}::chunk-{idx + 1}"
            doc_chunk_ids.append(chunk_id)
            store.upsert_node(
                label="Chunk",
                key_field="chunk_id",
                key_value=chunk_id,
                properties={
                    "chunk_id": chunk_id,
                    "doc_id": doc_id,
                    "title": doc["title"],
                    "publisher": doc["publisher"],
                    "edition": doc["edition"],
                    "section": sec["section"],
                    "keywords": sec.get("keywords", []),
                    "text": sec["text"],
                    "embedding": vec,
                    "embedding_model": provider.model_version,
                    "source_sha256": actual_sha,
                    "namespace": "public",
                    "extractor_version": "curated-v1",
                },
            )
            store.upsert_edge(
                src_label="Document",
                src_key_field="doc_id",
                src_key_value=doc_id,
                rel_type="CONTAINS",
                dst_label="Chunk",
                dst_key_field="chunk_id",
                dst_key_value=chunk_id,
                properties={"order": idx + 1},
            )
            report.chunks_ingested += 1

        # Upsert validated public entities
        for ent in doc.get("entities", []):
            label = str(ent.get("label", ""))
            canonical_id = str(ent.get("canonical_id", ""))
            if label not in ALLOWED_NODE_LABELS or label not in PUBLIC_LABELS:
                _quarantine(
                    report,
                    item_id=f"{doc_id}:{canonical_id}",
                    reason=f"Disallowed public entity label '{label}'",
                )
                continue
            if not canonical_id:
                _quarantine(report, item_id=doc_id, reason="Entity missing canonical_id")
                continue

            props = {
                k: v
                for k, v in ent.items()
                if k not in {"label", "canonical_id"}
            }
            props.update(
                {
                    "canonical_id": canonical_id,
                    "source_doc_id": doc_id,
                    "namespace": "public",
                    "extractor_version": "curated-v1",
                }
            )
            store.upsert_node(
                label=label,
                key_field="canonical_id",
                key_value=canonical_id,
                properties=props,
            )
            # Link supporting chunk citations to entity
            if doc_chunk_ids:
                store.upsert_edge(
                    src_label=label,
                    src_key_field="canonical_id",
                    src_key_value=canonical_id,
                    rel_type="CITES",
                    dst_label="Document",
                    dst_key_field="doc_id",
                    dst_key_value=doc_id,
                    properties={"edition": doc["edition"]},
                )
            report.entities_upserted += 1

        # Upsert schema-constrained relationships
        for rel in doc.get("relations", []):
            s_lbl = str(rel.get("source_label", ""))
            d_lbl = str(rel.get("target_label", ""))
            r_type = str(rel.get("type", ""))
            s_id = str(rel.get("source_id", ""))
            d_id = str(rel.get("target_id", ""))

            if (
                s_lbl not in PUBLIC_LABELS
                or d_lbl not in PUBLIC_LABELS
                or r_type not in ALLOWED_RELATIONSHIPS
            ):
                _quarantine(
                    report,
                    item_id=f"{doc_id}:{s_id}->{r_type}->{d_id}",
                    reason="Schema validation failed for curated relationship",
                )
                continue

            rel_props = dict(rel.get("properties", {}))
            rel_props["source_doc_id"] = doc_id
            rel_props["extractor_version"] = "curated-v1"
            store.upsert_edge(
                src_label=s_lbl,
                src_key_field="canonical_id",
                src_key_value=s_id,
                rel_type=r_type,
                dst_label=d_lbl,
                dst_key_field="canonical_id",
                dst_key_value=d_id,
                properties=rel_props,
            )
            report.relations_upserted += 1

    return report


def main() -> None:
    """CLI entrypoint to apply Neo4j schema constraints/indexes and seed curated KB."""
    client = get_neo4j_client()
    if not client.verify_connectivity():
        raise SystemExit("ERROR: Neo4j is not reachable. Start Neo4j first.")
    applied = ensure_neo4j_schema(client)
    store = Neo4jGraphStore(client)
    report = seed_knowledge_base(store)
    print(
        f"Schema statements={applied}, docs={report.documents_ingested}, "
        f"chunks={report.chunks_ingested}, entities={report.entities_upserted}, "
        f"relations={report.relations_upserted}, quarantined={len(report.quarantined_items)}"
    )
    client.close()


if __name__ == "__main__":
    main()
