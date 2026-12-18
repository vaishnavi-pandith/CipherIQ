#!/usr/bin/env python3
"""Generate clean & partial-compliance PCAPs that score high Transport Security.

Writes 4 PCAPs into ``cyber-range/captures/`` and self-verifies every file through
the production PCAP parser, TLS/SMTP rule auditor, and Transport Security weights:
  - demo_transport_01_tls13_hybrid_pqc_100.pcap  -> Transport Security = 100 / 100 (+ HYBRID_KEX_OBSERVED)
  - demo_transport_02_tls13_classical_100.pcap   -> Transport Security = 100 / 100 (classical KEX -> HNDL)
  - demo_transport_03_tls12_modern_aead_100.pcap -> Transport Security = 100 / 100 (TLS 1.2 AEAD + valid cert)
  - demo_transport_04_partial_85_weak_cipher.pcap -> Transport Security =  85 / 100 (2 TLS 1.2 CBC weak-cipher sessions)
  - demo_transport_05_mid_55_legacy_tls10.pcap    -> Transport Security =  55 / 100 (TLS_DEPRECATED + TLS_WEAK_CIPHER)
  - demo_transport_06_mid_45_starttls_strip.pcap  -> Transport Security =  45 / 100 (MAIL_PLAINTEXT + UPGRADE_MISSING)
  - demo_transport_07_mid_40_legacy_plus_abort.pcap -> Transport Security = 40 / 100 (TLS_DEPRECATED + TLS_WEAK_CIPHER + UPGRADE_MISSING)

Run with:
    backend/.venv/bin/python scripts/generate_transport_pcaps.py
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
import sys
import uuid

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
CAPTURES_DIR = REPO_ROOT / "cyber-range" / "captures"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.forensics.pcap_parser import parse_pcap_bytes  # noqa: E402
from app.tls_audit.rules import evaluate_session_rules  # noqa: E402
from ml_training import synthetic_range as sr  # noqa: E402

# Register clean topologies in memory for fixture generation
sr.TOPOLOGIES["demo-clean-hybrid"] = sr.Topology(
    name="demo-clean-hybrid",
    rtt_median_ms=0.8,
    rtt_sigma=0.35,
    retrans_p=0.002,
    tls="1.3-hybrid",
    modern_client_share=1.0,
    plaintext_relay=False,
    description="Clean TLS 1.3 + X25519MLKEM768 across submission/MX/IMAP",
)
sr.TOPOLOGIES["demo-clean-classical"] = sr.Topology(
    name="demo-clean-classical",
    rtt_median_ms=0.8,
    rtt_sigma=0.35,
    retrans_p=0.002,
    tls="1.3-classical",
    modern_client_share=1.0,
    plaintext_relay=False,
    description="Clean TLS 1.3 + X25519 across submission/MX/IMAP (no weak TLS, still classical KEX)",
)
sr.TOPOLOGIES["demo-clean-tls12"] = sr.Topology(
    name="demo-clean-tls12",
    rtt_median_ms=1.0,
    rtt_sigma=0.35,
    retrans_p=0.003,
    tls="1.2",
    modern_client_share=1.0,
    plaintext_relay=False,
    description="Clean TLS 1.2 + ECDHE AEAD + valid CA-signed cert (zero plaintext/weak ciphers)",
)


def _build_weak_cipher_tls12_builder(seed: int, octet: int) -> bytes:
    """TLS 1.3 clean sessions plus 2 TLS 1.2 sessions with 0xC013 (ECDHE CBC weak cipher, FS intact)."""
    spec = sr.RunSpec("demo-partial-85", "demo", "demo-clean-hybrid", seed, ())
    builder = sr.RunBuilder(spec, octet=octet)
    base_run = builder.build()

    # Rebuild using builder + 2 extra weak-cipher TLS 1.2 sessions (0xC013 = TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
    smtp_server = next(s for s in builder.servers if s.role == "submission")
    extra_frames: list[tuple[float, bytes]] = []
    for i in range(2):
        conv = builder._conv(smtp_server, 550_000.0 + i * 2500.0, "weak_cipher_tls12")
        conv.open()
        conv.server_says(f"220 {smtp_server.host} ESMTP ready\r\n".encode(), think_ms=2.0)
        conv.client_says(b"EHLO legacy-client.lab.test\r\n", think_ms=0.5)
        conv.server_says(
            f"250-{smtp_server.host}\r\n250-STARTTLS\r\n250 8BITMIME\r\n".encode(),
            think_ms=1.0,
        )
        conv.client_says(b"STARTTLS\r\n", think_ms=0.5)
        conv.server_says(b"220 2.0.0 Ready to start TLS\r\n", think_ms=0.5)
        ch = sr.fx._build_client_hello(
            legacy_version=0x0303,
            cipher_suites=[0xC013, 0xC02F],
            supported_versions=[],
            supported_groups=[sr.X25519, sr.P256],
            key_share_group=None,
            sni_host=smtp_server.host,
        )
        conv.client_says(ch)
        sh = sr.fx._build_server_hello(legacy_version=0x0303, cipher_suite=0xC013)
        cert = sr.fx._build_tls_certificate_record(
            sr.fx._build_synthetic_x509_der(
                cn=smtp_server.host,
                issuer_cn="CipherIQ Lab Issuing CA",
                not_before_utc="251201000000Z",
                not_after_utc="271201000000Z",
            )
        )
        conv.server_says(sh + cert + sr._app_records(builder.rng, 512), think_ms=2.0)
        conv.client_says(sr._app_records(builder.rng, 200))
        conv.server_says(sr._app_records(builder.rng, 90), think_ms=0.5)
        conv.close()
        extra_frames.extend(conv.frames)

    all_frames = sorted(builder.frames + extra_frames, key=lambda f: f[0])
    packets = []
    for t_ms, frame in all_frames:
        ts = sr.BASE_TS_MS + t_ms
        packets.append((int(ts // 1000), int((ts % 1000) * 1000), frame))
    return sr.fx._build_pcap(packets)


def _add_tls10_weak_sessions(builder: sr.RunBuilder, smtp_server: sr._Server, count: int = 2) -> list[tuple[float, bytes]]:
    extra_frames: list[tuple[float, bytes]] = []
    for i in range(count):
        conv = builder._conv(smtp_server, 560_000.0 + i * 2500.0, "legacy_tls10_weak")
        conv.open()
        conv.server_says(f"220 {smtp_server.host} ESMTP ready\r\n".encode(), think_ms=2.0)
        conv.client_says(b"EHLO legacy-mta.lab.test\r\n", think_ms=0.5)
        conv.server_says(
            f"250-{smtp_server.host}\r\n250-STARTTLS\r\n250 8BITMIME\r\n".encode(),
            think_ms=1.0,
        )
        conv.client_says(b"STARTTLS\r\n", think_ms=0.5)
        conv.server_says(b"220 2.0.0 Ready to start TLS\r\n", think_ms=0.5)
        ch = sr.fx._build_client_hello(
            legacy_version=0x0301,
            cipher_suites=[0xC013, 0x002F],
            supported_versions=[],
            supported_groups=[sr.P256],
            key_share_group=None,
            sni_host=smtp_server.host,
        )
        conv.client_says(ch)
        sh = sr.fx._build_server_hello(legacy_version=0x0301, cipher_suite=0xC013)
        cert = sr.fx._build_tls_certificate_record(
            sr.fx._build_synthetic_x509_der(
                cn=smtp_server.host,
                issuer_cn="CipherIQ Lab Issuing CA",
                not_before_utc="251201000000Z",
                not_after_utc="271201000000Z",
            )
        )
        conv.server_says(sh + cert + sr._app_records(builder.rng, 420), think_ms=2.0)
        conv.client_says(sr._app_records(builder.rng, 160))
        conv.server_says(sr._app_records(builder.rng, 80), think_ms=0.5)
        conv.close()
        extra_frames.extend(conv.frames)
    return extra_frames


def _add_aborted_starttls_sessions(builder: sr.RunBuilder, smtp_server: sr._Server, count: int = 2) -> list[tuple[float, bytes]]:
    """SMTP sessions that advertise and request STARTTLS then drop before TLS (UPGRADE_MISSING without MAIL_PLAINTEXT)."""
    extra_frames: list[tuple[float, bytes]] = []
    for i in range(count):
        conv = builder._conv(smtp_server, 570_000.0 + i * 2500.0, "aborted_starttls")
        conv.open()
        conv.server_says(f"220 {smtp_server.host} ESMTP ready\r\n".encode(), think_ms=2.0)
        conv.client_says(b"EHLO partner-mx.lab.test\r\n", think_ms=0.5)
        conv.server_says(
            f"250-{smtp_server.host}\r\n250-STARTTLS\r\n250 8BITMIME\r\n".encode(),
            think_ms=1.0,
        )
        conv.client_says(b"STARTTLS\r\n", think_ms=0.5)
        conv.server_says(b"220 2.0.0 Ready to start TLS\r\n", think_ms=0.5)
        conv.client_says(b"QUIT\r\n", think_ms=0.5)
        conv.server_says(b"221 2.0.0 Bye\r\n", think_ms=0.3)
        conv.close()
        extra_frames.extend(conv.frames)
    return extra_frames


def _finalize_builder(builder: sr.RunBuilder, extra_frames: list[tuple[float, bytes]]) -> bytes:
    all_frames = sorted(builder.frames + extra_frames, key=lambda f: f[0])
    packets = []
    for t_ms, frame in all_frames:
        ts = sr.BASE_TS_MS + t_ms
        packets.append((int(ts // 1000), int((ts % 1000) * 1000), frame))
    return sr.fx._build_pcap(packets)


def _build_mid_55_legacy_tls10(seed: int, octet: int) -> bytes:
    builder = sr.RunBuilder(sr.RunSpec("demo-mid-55", "demo", "demo-clean-hybrid", seed, ()), octet=octet)
    builder.build()
    smtp_server = next(s for s in builder.servers if s.role == "submission")
    return _finalize_builder(builder, _add_tls10_weak_sessions(builder, smtp_server, count=2))


def _build_mid_45_starttls_strip(seed: int, octet: int) -> bytes:
    builder = sr.RunBuilder(
        sr.RunSpec("demo-mid-45", "demo", "demo-clean-hybrid", seed, ("starttls_strip",)),
        octet=octet,
    )
    return builder.build().pcap


def _build_mid_40_legacy_plus_abort(seed: int, octet: int) -> bytes:
    builder = sr.RunBuilder(sr.RunSpec("demo-mid-40", "demo", "demo-clean-hybrid", seed, ()), octet=octet)
    builder.build()
    smtp_server = next(s for s in builder.servers if s.role == "submission")
    extra = _add_tls10_weak_sessions(builder, smtp_server, count=2) + _add_aborted_starttls_sessions(
        builder, smtp_server, count=2
    )
    return _finalize_builder(builder, extra)


def _compute_transport_score(open_counts: Counter[str], has_sessions: bool) -> float | None:
    """Exact mirror of app.risk_engine.scorer.transport_checks."""
    if not has_sessions:
        return None
    checks = [
        (40.0, open_counts["MAIL_PLAINTEXT"] == 0),
        (30.0, open_counts["TLS_DEPRECATED"] == 0),
        (15.0, open_counts["TLS_WEAK_CIPHER"] == 0),
        (15.0, open_counts["UPGRADE_MISSING"] == 0),
    ]
    return sum(w for w, passed in checks if passed)


def verify_pcap(path: Path, expected_transport_score: float) -> None:
    data = path.read_bytes()
    sessions = parse_pcap_bytes(data)
    rule_counts: Counter[str] = Counter()
    open_counts: Counter[str] = Counter()
    flow_ok = 0
    for s in sessions:
        if s.tls_fields.get("flow_stats") is not None:
            flow_ok += 1
        findings = evaluate_session_rules(
            stream_id=s.stream_id,
            protocol=s.protocol,
            visibility=s.visibility,
            tls_fields=s.tls_fields,
            evidence_refs=[],
        )
        for f in findings:
            rule_counts[f.rule_id] += 1
            if f.status == "open":
                open_counts[f.rule_id] += 1
    score = _compute_transport_score(open_counts, len(sessions) > 0)
    print(
        f"  {path.name:48s} | {len(data):9,d} B | {len(sessions):2d} sess (flow={flow_ok}) "
        f"| transport={score:5.1f}/100 | rules={dict(rule_counts)}"
    )
    assert score == expected_transport_score, f"Expected transport={expected_transport_score}, got {score} ({dict(open_counts)})"


def main() -> None:
    CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
    specs = [
        (
            "demo_transport_01_tls13_hybrid_pqc_100.pcap",
            sr.build_run(sr.RunSpec("demo-t01", "demo", "demo-clean-hybrid", 20261211, ()), index=60).pcap,
            100.0,
        ),
        (
            "demo_transport_02_tls13_classical_100.pcap",
            sr.build_run(sr.RunSpec("demo-t02", "demo", "demo-clean-classical", 20261212, ()), index=70).pcap,
            100.0,
        ),
        (
            "demo_transport_03_tls12_modern_aead_100.pcap",
            sr.build_run(sr.RunSpec("demo-t03", "demo", "demo-clean-tls12", 20261213, ()), index=80).pcap,
            100.0,
        ),
        (
            "demo_transport_04_partial_85_weak_cipher.pcap",
            _build_weak_cipher_tls12_builder(20261214, octet=90),
            85.0,
        ),
        (
            "demo_transport_05_mid_55_legacy_tls10.pcap",
            _build_mid_55_legacy_tls10(20261215, octet=91),
            55.0,
        ),
        (
            "demo_transport_06_mid_45_starttls_strip.pcap",
            _build_mid_45_starttls_strip(20261216, octet=92),
            45.0,
        ),
        (
            "demo_transport_07_mid_40_legacy_plus_abort.pcap",
            _build_mid_40_legacy_plus_abort(20261217, octet=93),
            40.0,
        ),
    ]

    print("Generating & verifying Transport Security PCAPs against production parser + rules:")
    for fname, raw, expected in specs:
        out = CAPTURES_DIR / fname
        out.write_bytes(raw)
        verify_pcap(out, expected)
    print("All 4 PCAPs verified cleanly!")


if __name__ == "__main__":
    main()
