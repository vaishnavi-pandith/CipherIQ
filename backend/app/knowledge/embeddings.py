"""Deterministic and optional SentenceTransformer 384-dim embeddings."""

from __future__ import annotations

import hashlib
import math
import os
import re
from typing import Protocol

import numpy as np

from app.core.config import get_settings

EMBEDDING_DIM = 384

_TOKEN_RE = re.compile(r"[a-z0-9]+(?:[-_.][a-z0-9]+)*")

_SYNONYM_EXPANSIONS: dict[str, tuple[str, ...]] = {
    "hndl": ("harvest", "decrypt", "later", "quantum", "classical", "x25519", "rsa"),
    "harvest": ("hndl", "quantum", "decrypt", "later"),
    "quantum": ("pqc", "post-quantum", "ml-kem-768", "ml-dsa-65", "fips", "hndl"),
    "pqc": ("post-quantum", "ml-kem-768", "ml-dsa-65", "hybrid_pqc_v1", "fips-203"),
    "kyber": ("ml-kem", "ml-kem-768", "fips-203"),
    "dilithium": ("ml-dsa", "ml-dsa-65", "fips-204"),
    "starttls": ("rfc-3207", "smtp", "upgrade_missing", "downgrade", "cwe-319"),
    "plaintext": ("cleartext", "cwe-319", "mail_plaintext"),
    "deprecated": ("tls_1_0", "tls_1_1", "cwe-327", "rfc-8996", "tls_deprecated"),
    "certificate": ("cwe-295", "cert_invalid", "observability_gap", "x509"),
}


class EmbeddingProvider(Protocol):
    """Protocol for text embedding providers returning fixed 384-dim vectors."""

    model_version: str

    def embed_text(self, text: str) -> list[float]:
        """Embed a single text string into a normalized 384-dim vector."""
        ...

    def embed_batch(self, texts: list[str]) -> list[list[float]]:
        """Embed multiple text strings."""
        ...


def _tokenize_with_features(text: str) -> list[tuple[str, float]]:
    lowered = text.lower()
    raw_tokens = _TOKEN_RE.findall(lowered)
    features: list[tuple[str, float]] = []

    for tok in raw_tokens:
        # Boost canonical identifiers like fips-203, ml-kem-768, cwe-327, rfc-8446
        is_identifier = any(c.isdigit() for c in tok) or "-" in tok or "_" in tok
        weight = 2.5 if is_identifier else 1.0
        features.append((f"w:{tok}", weight))
        # Also split hyphen/underscore parts for partial matching
        if "-" in tok or "_" in tok:
            for part in re.split(r"[-_.]", tok):
                if part:
                    features.append((f"p:{part}", 1.25))
        # Domain synonym bridges for semantic recall in deterministic mode
        for syn in _SYNONYM_EXPANSIONS.get(tok, ()):
            features.append((f"w:{syn}", 0.7))

    # Word bigrams
    for i in range(len(raw_tokens) - 1):
        features.append((f"bg:{raw_tokens[i]}+{raw_tokens[i + 1]}", 1.4))

    # Character n-grams (3..4) for morphological overlap
    for tok in raw_tokens:
        if len(tok) >= 4:
            for n in (3, 4):
                for j in range(len(tok) - n + 1):
                    features.append((f"cg:{tok[j:j + n]}", 0.35))

    return features


class DeterministicHashEmbedder:
    """Zero-network deterministic 384-dim signed feature-hashing embedder."""

    def __init__(self, dim: int = EMBEDDING_DIM) -> None:
        self.dim = dim
        self.model_version = "deterministic-hash-384-v1"

    def embed_text(self, text: str) -> list[float]:
        vec = np.zeros(self.dim, dtype=np.float32)
        for feat, weight in _tokenize_with_features(text):
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            idx = int.from_bytes(digest[:4], "little") % self.dim
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign * weight
        norm = float(np.linalg.norm(vec))
        if norm > 0.0:
            vec /= norm
        return [float(x) for x in vec.tolist()]

    def embed_batch(self, texts: list[str]) -> list[list[float]]:
        return [self.embed_text(t) for t in texts]


class SentenceTransformerEmbedder:
    """Optional SentenceTransformers wrapper gated behind CIPHERIQ_USE_SENTENCE_TRANSFORMERS."""

    def __init__(self, model_name: str) -> None:
        from sentence_transformers import SentenceTransformer

        self._model = SentenceTransformer(model_name)
        self.model_version = model_name

    def embed_text(self, text: str) -> list[float]:
        arr = self._model.encode(text, normalize_embeddings=True)
        return [float(x) for x in arr.tolist()]

    def embed_batch(self, texts: list[str]) -> list[list[float]]:
        arr = self._model.encode(texts, normalize_embeddings=True)
        return [[float(x) for x in row.tolist()] for row in arr]


def get_embedding_provider() -> EmbeddingProvider:
    """Return SentenceTransformers if explicitly enabled and installed, else deterministic hash."""
    if os.getenv("CIPHERIQ_USE_SENTENCE_TRANSFORMERS", "").lower() == "true":
        try:
            settings = get_settings()
            return SentenceTransformerEmbedder(settings.embedding_model)
        except Exception:
            pass
    return DeterministicHashEmbedder(dim=EMBEDDING_DIM)


def cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    """Compute cosine similarity safely between two equal-length vectors."""
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)
