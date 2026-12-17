"""Endpoint hybrid PQC crypto engine package (Dev 1)."""

from crypto_engine.envelope import (
    HYBRID_PROFILE,
    MIME_CONTENT_TYPE,
    AttachmentData,
    OpenedMessage,
    ProtectedEnvelope,
    extract_envelope_bytes_from_mime,
    protect_mime,
    verify_and_open,
)
from crypto_engine.errors import (
    AuthFailedError,
    CryptoEngineError,
    InvalidEnvelopeError,
    KeyUnavailableError,
    ReplayError,
    UnsupportedProfileError,
    UntrustedKeyError,
)
from crypto_engine.provider import LibOqsProvider, compute_bundle_fingerprint
from crypto_engine.replay_cache import ReplayCache

__all__ = [
    "AttachmentData",
    "AuthFailedError",
    "CryptoEngineError",
    "HYBRID_PROFILE",
    "InvalidEnvelopeError",
    "KeyUnavailableError",
    "LibOqsProvider",
    "MIME_CONTENT_TYPE",
    "OpenedMessage",
    "ProtectedEnvelope",
    "ReplayCache",
    "ReplayError",
    "UnsupportedProfileError",
    "UntrustedKeyError",
    "compute_bundle_fingerprint",
    "extract_envelope_bytes_from_mime",
    "protect_mime",
    "verify_and_open",
]
