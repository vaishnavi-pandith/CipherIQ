"""Small reproducible retrieval-only comparison; run python -m app.knowledge.benchmark."""

import hashlib
import json
import platform
import statistics
import subprocess
import time
from uuid import UUID

from app.knowledge.embeddings import DeterministicHashEmbedder
from app.knowledge.ingest import DEFAULT_KB_DIR, seed_knowledge_base
from app.knowledge.retrieval import HybridGraphRAGService
from app.knowledge.store import InMemoryGraphStore

# Preliminary document-level labels, not independently reviewed relevance judgments.
QUESTIONS = [
    ("Which standard specifies ML-KEM?", ["NIST-FIPS-203"]),
    ("Which standard specifies ML-DSA signatures?", ["NIST-FIPS-204"]),
    ("What does RFC 8446 specify?", ["RFC-8446"]),
    ("What does RFC 3207 say about STARTTLS?", ["RFC-3207"]),
    ("What is harvest now decrypt later exposure?", ["ADVISORY-BUNDLE-2026-01"]),
    ("How does SMTP upgrade plaintext connection to TLS?", ["RFC-3207"]),
    (
        "Which key establishment algorithm is standardized in FIPS 203?",
        ["NIST-FIPS-203"],
    ),
    ("What signature scheme is standardized by FIPS 204?", ["NIST-FIPS-204"]),
    ("Which RFC describes the TLS 1.3 handshake?", ["RFC-8446"]),
    (
        "What risks are associated with deprecated cryptography?",
        ["ADVISORY-BUNDLE-2026-01"],
    ),
]


def main() -> None:
    store = InMemoryGraphStore()
    embedder = DeterministicHashEmbedder()
    report = seed_knowledge_base(store, embedder=embedder)
    if report.quarantined_items:
        raise RuntimeError(
            f"Knowledge ingestion quarantined items: {report.quarantined_items}"
        )
    service = HybridGraphRAGService(store, embedder=embedder)
    tenant = UUID("11111111-1111-4111-8111-111111111111")
    results = []
    for question, expected in QUESTIONS:
        methods = {}
        for mode in ("vector", "hybrid"):
            start = time.perf_counter()
            if mode == "vector":
                chunks = store.vector_chunks(
                    embedding=embedder.embed_text(question), top_k=5
                )
                docs = [node["properties"]["doc_id"] for node, _ in chunks]
            else:
                docs = [
                    row["doc_id"]
                    for row in service.search_knowledge(
                        tenant_id=tenant, query=question, top_k=5
                    )["citations"]
                ]
            elapsed = (time.perf_counter() - start) * 1000
            first = next((i for i, doc in enumerate(docs, 1) if doc in expected), None)
            methods[mode] = {
                "documents": docs,
                "recall_at_5": len(set(docs) & set(expected)) / len(expected),
                "reciprocal_rank": 1 / first if first else 0,
                "latency_ms": round(elapsed, 3),
            }
        results.append(
            {"question": question, "expected_documents": expected, "methods": methods}
        )
    summary = {}
    for mode in ("vector", "hybrid"):
        summary[mode] = {
            metric: round(
                statistics.mean(row["methods"][mode][metric] for row in results), 4
            )
            for metric in ("recall_at_5", "reciprocal_rank", "latency_ms")
        }
    manifest = (DEFAULT_KB_DIR / "manifests" / "sources.json").read_bytes()
    output = {
        "methodology": "single run, in-memory graph, document-level relevance; preliminary labels",
        "limitations": [
            "No human review",
            "No answer generation, citation entailment or path correctness assessment",
            "No unanswerable or tenant-isolation evaluation",
            "Not a Neo4j latency benchmark",
        ],
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor() or "not reported",
        "commit": subprocess.run(
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=False
        ).stdout.strip()
        or "unavailable",
        "questions_sha256": hashlib.sha256(
            json.dumps(QUESTIONS, sort_keys=True).encode()
        ).hexdigest(),
        "embedding": embedder.model_version,
        "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
        "documents": report.documents_ingested,
        "chunks": report.chunks_ingested,
        "summary": summary,
        "questions": results,
    }
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
