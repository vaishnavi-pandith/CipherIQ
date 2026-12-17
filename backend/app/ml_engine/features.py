"""Versioned, leakage-safe session feature extraction for the M04 anomaly engine.

Inputs are parser metadata only (``tls_fields`` + ``flow_stats``). The extractor never
sees message bodies, keys, user identifiers, IP addresses, hostnames, SNI or capture
labels, so the model cannot memorise *who* or *which scenario*; it can only learn
*how a session behaved*.

Every feature is either a number or ``None`` (missing). Missing is never silently
turned into 0: the vectoriser imputes the training median *and* sets an explicit
``<name>__missing`` indicator so "not observable" stays visible to the model and to
the explanation.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
import math
from typing import Any, Iterable, Literal

from app.tls_audit.iana_registry import lookup_cipher_suite, lookup_named_group

FEATURE_SCHEMA_VERSION = "cipheriq-session-fs/2"
CONTEXT_WINDOW_SECONDS = 60.0

FeatureGroup = Literal["session", "context"]
FeatureKind = Literal["numeric", "binary"]


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    label: str
    group: FeatureGroup
    kind: FeatureKind
    transform: Literal["log1p", "none"]
    unit: str
    description: str
    can_be_missing: bool = False


FEATURES: tuple[FeatureSpec, ...] = (
    FeatureSpec("tcp_rtt_ms", "TCP round trip", "session", "numeric", "log1p", "ms",
                "SYN to SYN/ACK delay seen on the wire.", can_be_missing=True),
    FeatureSpec("tls_handshake_ms", "TLS handshake latency", "session", "numeric", "log1p", "ms",
                "ClientHello to ServerHello delay; a relay in the path adds an upstream round trip.",
                can_be_missing=True),
    FeatureSpec("handshake_rtt_excess", "TLS slower than the network explains", "session", "numeric", "none",
                "log ratio",
                "log(1+TLS handshake ms) - log(1+TCP RTT ms); an interception relay terminates TCP locally "
                "but must wait on its own upstream handshake.", can_be_missing=True),
    FeatureSpec("starttls_upgrade_ms", "STARTTLS upgrade latency", "session", "numeric", "log1p", "ms",
                "STARTTLS command to first TLS record.", can_be_missing=True),
    FeatureSpec("duration_ms", "Session duration", "session", "numeric", "log1p", "ms",
                "First to last packet of the TCP stream."),
    FeatureSpec("packets", "Packets", "session", "numeric", "log1p", "count",
                "Total TCP packets in the stream."),
    FeatureSpec("c2s_bytes", "Client to server bytes", "session", "numeric", "log1p", "bytes",
                "Reassembled client payload bytes (metadata count only)."),
    FeatureSpec("s2c_bytes", "Server to client bytes", "session", "numeric", "log1p", "bytes",
                "Reassembled server payload bytes (metadata count only)."),
    FeatureSpec("byte_asymmetry", "Download/upload asymmetry", "session", "numeric", "none", "log ratio",
                "log(1+server bytes) - log(1+client bytes); bulk mailbox pulls are strongly positive."),
    FeatureSpec("iat_cv", "Timing jitter", "session", "numeric", "none", "coefficient",
                "Coefficient of variation of packet inter-arrival times.", can_be_missing=True),
    FeatureSpec("retrans_ratio", "Retransmission ratio", "session", "numeric", "none", "ratio",
                "Retransmitted payload segments / payload segments."),
    FeatureSpec("rst", "Reset teardown", "session", "binary", "none", "flag",
                "Stream ended with a TCP RST."),
    FeatureSpec("tls_alert", "TLS alert", "session", "binary", "none", "flag",
                "A TLS alert record was observed."),
    FeatureSpec("handshake_incomplete", "Handshake incomplete", "session", "binary", "none", "flag",
                "ClientHello seen but no ServerHello.", can_be_missing=True),
    FeatureSpec("plaintext_mail", "Plaintext mail commands", "session", "binary", "none", "flag",
                "MAIL FROM / RCPT TO / DATA seen in clear text."),
    FeatureSpec("starttls_offered_unused", "STARTTLS offered but unused", "session", "binary", "none", "flag",
                "Server advertised STARTTLS and the client never upgraded."),
    FeatureSpec("tls_version_ord", "TLS version", "session", "numeric", "none", "ordinal",
                "0 = TLS 1.0 … 3 = TLS 1.3.", can_be_missing=True),
    FeatureSpec("kex_class", "Key-exchange class", "session", "numeric", "none", "ordinal",
                "0 = static RSA (no FS), 1 = classical FS, 2 = hybrid PQC.", can_be_missing=True),
    FeatureSpec("pqc_offered_not_negotiated", "PQC offered, not negotiated", "session", "binary", "none", "flag",
                "Client offered a hybrid PQC group but the session settled on a classical one.",
                can_be_missing=True),
    FeatureSpec("pair_session_rate", "This client's sessions to this server per minute", "context", "numeric",
                "log1p", "per min",
                f"Same client to the same server within ±{int(CONTEXT_WINDOW_SECONDS)} s. Scoped to the "
                "pair so a burst does not taint other users of the server."),
    FeatureSpec("pair_failed_ratio", "This client's failed sessions nearby", "context", "numeric", "none", "ratio",
                "Share of the same client's nearby sessions to this server that reset, alerted or never "
                "completed TLS."),
    FeatureSpec("peer_tls_share", "Server's TLS share in this capture", "context", "numeric", "none", "ratio",
                "Share of sessions to the same server that negotiated TLS; a plaintext session to a server "
                "that otherwise speaks TLS looks like STARTTLS stripping."),
    FeatureSpec("peer_kex_regression", "PQC offered, server's best not used", "context", "binary",
                "none", "flag",
                "Client offered hybrid PQC; the same server negotiated it with others in this capture "
                "but not in this session.",
                can_be_missing=True),
)

FEATURE_BY_NAME: dict[str, FeatureSpec] = {f.name: f for f in FEATURES}

# Semantic views for feature-bagged Isolation Forest (Lazarevic & Kumar, KDD 2005). One forest
# per view keeps a single-feature anomaly (e.g. relay latency) from being masked by 25 other
# columns; the model score is the max over views, so the flag also says *which* view fired.
VIEWS: dict[str, str] = {
    "timing": "Timing (RTT, handshake, jitter, retransmissions)",
    "volume": "Volume (duration, packets, bytes, asymmetry)",
    "protocol": "Protocol outcome (upgrade, alerts, resets, TLS version, key exchange)",
    "context": "Same-server context in this capture",
}
FEATURE_VIEW: dict[str, str] = {
    "tcp_rtt_ms": "timing", "tls_handshake_ms": "timing", "handshake_rtt_excess": "timing",
    "starttls_upgrade_ms": "timing", "iat_cv": "timing", "retrans_ratio": "timing",
    "duration_ms": "volume", "packets": "volume", "c2s_bytes": "volume", "s2c_bytes": "volume",
    "byte_asymmetry": "volume",
    "rst": "protocol", "tls_alert": "protocol", "handshake_incomplete": "protocol",
    "plaintext_mail": "protocol", "starttls_offered_unused": "protocol", "tls_version_ord": "protocol",
    "kex_class": "protocol", "pqc_offered_not_negotiated": "protocol",
    "pair_session_rate": "context", "pair_failed_ratio": "context", "peer_tls_share": "context",
    "peer_kex_regression": "context",
}
assert set(FEATURE_VIEW) == {f.name for f in FEATURES}, "every feature needs a view"
SESSION_FEATURES: tuple[str, ...] = tuple(f.name for f in FEATURES if f.group == "session")
ALL_FEATURES: tuple[str, ...] = tuple(f.name for f in FEATURES)


@dataclass
class SessionRecord:
    """Parser output for one TCP stream. ``group_key`` scopes context (normally capture id)."""

    group_key: str
    server_key: str
    observed_at: datetime
    protocol: str
    tls_fields: dict[str, Any]
    ref: str = ""
    client_key: str = ""  # grouping only (never a feature value)


@dataclass
class FeatureRow:
    ref: str
    values: dict[str, float | None]
    flow_stats_present: bool
    missing: list[str] = field(default_factory=list)


def _flag(value: Any) -> float:
    return 1.0 if bool(value) else 0.0


def _num(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        out = float(value)
    except (TypeError, ValueError):
        return None
    return out if math.isfinite(out) else None


_TLS_VERSION_ORD = {0x0301: 0.0, 0x0302: 1.0, 0x0303: 2.0, 0x0304: 3.0}


def _kex_class(tls: dict[str, Any]) -> float | None:
    if not tls.get("tls_observed") or not (tls.get("flow_stats") or {}).get("server_hello_observed", True):
        return None
    group = lookup_named_group(tls.get("negotiated_group_code"))
    if group is not None and group.quantum_safe_hybrid:
        return 2.0
    if tls.get("tls_version_code") == 0x0304:
        return 1.0  # every TLS 1.3 key exchange is forward secret; hybrid handled above
    cipher = lookup_cipher_suite(tls.get("cipher_suite_code"))
    if cipher is None:
        return None
    if cipher.kex_family == "rsa_static":
        return 0.0
    return 1.0


def _offered_pqc(tls: dict[str, Any]) -> bool:
    for code in list(tls.get("offered_groups_codes") or []):
        info = lookup_named_group(code)
        if info is not None and info.quantum_safe_hybrid:
            return True
    return False


def _session_values(tls: dict[str, Any]) -> tuple[dict[str, float | None], bool]:
    fs: dict[str, Any] = dict(tls.get("flow_stats") or {})
    present = bool(fs)
    c2s = _num(tls.get("c2s_bytes")) or 0.0
    s2c = _num(tls.get("s2c_bytes")) or 0.0
    packets = _num(tls.get("packet_count")) or 0.0

    iat_mean = _num(fs.get("iat_mean_ms"))
    iat_std = _num(fs.get("iat_std_ms"))
    iat_cv = (iat_std / iat_mean) if (iat_mean and iat_std is not None and iat_mean > 0) else None

    payload_pkts = _num(fs.get("payload_packets")) or 0.0
    retrans = _num(fs.get("retransmissions")) or 0.0

    client_hello = bool(fs.get("client_hello_observed")) if present else bool(tls.get("tls_observed"))
    server_hello = bool(fs.get("server_hello_observed")) if present else bool(tls.get("tls_version"))

    kex = _kex_class(tls)
    tls_version_ord = (
        _TLS_VERSION_ORD.get(int(tls["tls_version_code"]))
        if tls.get("tls_observed") and tls.get("tls_version_code") is not None
        else None
    )
    pqc_gap: float | None
    if not client_hello:
        pqc_gap = None
    elif not server_hello:
        pqc_gap = None
    else:
        pqc_gap = 1.0 if (_offered_pqc(tls) and kex is not None and kex < 2.0) else 0.0

    tcp_rtt = _num(fs.get("tcp_rtt_ms"))
    tls_hs = _num(fs.get("tls_handshake_ms"))
    values: dict[str, float | None] = {
        "tcp_rtt_ms": tcp_rtt,
        "handshake_rtt_excess": (
            math.log1p(tls_hs) - math.log1p(tcp_rtt) if tls_hs is not None and tcp_rtt is not None else None
        ),
        "tls_handshake_ms": tls_hs,
        "starttls_upgrade_ms": _num(fs.get("starttls_upgrade_ms")),
        "duration_ms": _num(fs.get("duration_ms")) if present else None,
        "packets": packets,
        "c2s_bytes": c2s,
        "s2c_bytes": s2c,
        "byte_asymmetry": math.log1p(s2c) - math.log1p(c2s),
        "iat_cv": iat_cv,
        "retrans_ratio": (retrans / payload_pkts) if payload_pkts > 0 else 0.0,
        "rst": _flag(fs.get("rst_seen")) if present else None,
        "tls_alert": _flag(fs.get("tls_alert_seen")) if present else None,
        "handshake_incomplete": (1.0 if (client_hello and not server_hello) else 0.0) if client_hello else None,
        "plaintext_mail": _flag(tls.get("plaintext_mail_observed")),
        "starttls_offered_unused": _flag(
            tls.get("starttls_advertised") and not tls.get("starttls_requested")
        ),
        "tls_version_ord": tls_version_ord,
        "kex_class": kex,
        "pqc_offered_not_negotiated": pqc_gap,
    }
    return values, present


def _failed(values: dict[str, float | None]) -> bool:
    return bool(values.get("rst")) or bool(values.get("tls_alert")) or bool(
        values.get("handshake_incomplete")
    )


def extract_batch(records: Iterable[SessionRecord]) -> list[FeatureRow]:
    """Extract session + context features; context only looks inside the same group."""
    recs = list(records)
    base: list[tuple[SessionRecord, dict[str, float | None], bool]] = []
    for rec in recs:
        values, present = _session_values(rec.tls_fields)
        base.append((rec, values, present))

    by_server: dict[tuple[str, str], list[int]] = defaultdict(list)
    by_pair: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for idx, (rec, _v, _p) in enumerate(base):
        by_server[(rec.group_key, rec.server_key)].append(idx)
        by_pair[(rec.group_key, rec.client_key, rec.server_key)].append(idx)

    rows: list[FeatureRow] = []
    for idx, (rec, values, present) in enumerate(base):
        peers = by_server[(rec.group_key, rec.server_key)]
        pair = by_pair[(rec.group_key, rec.client_key, rec.server_key)]
        t0 = rec.observed_at.timestamp()
        window = [
            j for j in pair
            if abs(base[j][0].observed_at.timestamp() - t0) <= CONTEXT_WINDOW_SECONDS
        ]
        out = dict(values)
        out["pair_session_rate"] = len(window) / (2 * CONTEXT_WINDOW_SECONDS / 60.0)
        out["pair_failed_ratio"] = (
            sum(1 for j in window if _failed(base[j][1])) / len(window) if window else 0.0
        )
        out["peer_tls_share"] = sum(
            1 for j in peers if base[j][0].tls_fields.get("tls_observed")
        ) / len(peers)
        best_kex = max(
            (base[j][1]["kex_class"] for j in peers if base[j][1]["kex_class"] is not None),
            default=None,
        )
        own_kex = values["kex_class"]
        # Only a regression the client could have avoided: it offered hybrid PQC, the server
        # negotiated something stronger with someone else, and this session got less.
        # A legacy client that never offered PQC is not a downgrade.
        out["peer_kex_regression"] = (
            None
            if own_kex is None or best_kex is None
            else (1.0 if own_kex < best_kex and _offered_pqc(rec.tls_fields) else 0.0)
        )
        missing = [name for name in ALL_FEATURES if out.get(name) is None]
        rows.append(FeatureRow(ref=rec.ref, values=out, flow_stats_present=present, missing=missing))
    return rows


def transform(name: str, value: float) -> float:
    spec = FEATURE_BY_NAME[name]
    if spec.transform == "log1p":
        return math.log1p(max(value, 0.0))
    return value
