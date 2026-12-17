"""Deterministic synthetic PCAP generator for Cyber Range scenarios S01-S05."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import socket
import struct
from typing import Any

CAPTURES_DIR = Path(__file__).resolve().parents[1] / "captures"
MANIFEST_PATH = Path(__file__).resolve().parents[1] / "manifests" / "sprint1_manifest.json"
GENERATOR_VERSION = "1.0.0"
BASE_TS_SEC = 1_765_960_000  # Fixed deterministic timestamp for reproducible SHA-256 hashes


def _ip_bytes(addr: str) -> bytes:
    return socket.inet_aton(addr)


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for idx in range(0, len(data), 2):
        total += (data[idx] << 8) + data[idx + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _eth_ipv4_tcp_frame(
    *,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes,
    ip_id: int,
) -> bytes:
    eth_hdr = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    tcp_hdr_len = 20
    ip_total_len = 20 + tcp_hdr_len + len(payload)

    ip_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0x00,
        ip_total_len,
        ip_id & 0xFFFF,
        0x4000,
        64,
        6,
        0,
        _ip_bytes(src_ip),
        _ip_bytes(dst_ip),
    )
    ip_csum = _checksum(ip_no_csum)
    ip_hdr = ip_no_csum[:10] + struct.pack("!H", ip_csum) + ip_no_csum[12:]

    tcp_no_csum = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        (5 << 4),
        flags,
        65535,
        0,
        0,
    )
    pseudo = struct.pack(
        "!4s4sBBH",
        _ip_bytes(src_ip),
        _ip_bytes(dst_ip),
        0,
        6,
        tcp_hdr_len + len(payload),
    )
    tcp_csum = _checksum(pseudo + tcp_no_csum + payload)
    tcp_hdr = tcp_no_csum[:16] + struct.pack("!H", tcp_csum) + tcp_no_csum[18:]
    return eth_hdr + ip_hdr + tcp_hdr + payload


def _build_pcap(packets: list[tuple[int, int, bytes]]) -> bytes:
    # Little-endian libpcap global header (LINKTYPE_ETHERNET = 1)
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    chunks = [header]
    for ts_sec, ts_usec, frame in packets:
        chunks.append(struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)))
        chunks.append(frame)
    return b"".join(chunks)


def _tls_ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _tls_record(content_type: int, legacy_version: int, fragment: bytes) -> bytes:
    return struct.pack("!BHH", content_type, legacy_version, len(fragment)) + fragment


def _tls_handshake(hs_type: int, body: bytes) -> bytes:
    return struct.pack("!B", hs_type) + len(body).to_bytes(3, "big") + body


def _build_client_hello(
    *,
    legacy_version: int,
    cipher_suites: list[int],
    supported_versions: list[int],
    supported_groups: list[int],
    key_share_group: int | None,
    sni_host: str = "mail.cipheriq.test",
) -> bytes:
    client_random = bytes(range(32))
    session_id = b""
    cs_bytes = b"".join(struct.pack("!H", cs) for cs in cipher_suites)

    # SNI extension (0x0000)
    host_bytes = sni_host.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(host_bytes)) + host_bytes
    sni_ext = _tls_ext(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry)

    # supported_groups extension (0x000a)
    grp_bytes = b"".join(struct.pack("!H", g) for g in supported_groups)
    grp_ext = _tls_ext(0x000A, struct.pack("!H", len(grp_bytes)) + grp_bytes)

    exts = [sni_ext, grp_ext]

    if supported_versions:
        sv_bytes = b"".join(struct.pack("!H", v) for v in supported_versions)
        exts.append(_tls_ext(0x002B, struct.pack("!B", len(sv_bytes)) + sv_bytes))

    if key_share_group is not None:
        key_bytes = b"\xAA" * 32
        ks_entry = struct.pack("!HH", key_share_group, len(key_bytes)) + key_bytes
        exts.append(_tls_ext(0x0033, struct.pack("!H", len(ks_entry)) + ks_entry))

    ext_block = b"".join(exts)
    body = (
        struct.pack("!H", legacy_version)
        + client_random
        + struct.pack("!B", len(session_id))
        + session_id
        + struct.pack("!H", len(cs_bytes))
        + cs_bytes
        + b"\x01\x00"  # null compression
        + struct.pack("!H", len(ext_block))
        + ext_block
    )
    return _tls_record(22, 0x0301, _tls_handshake(1, body))


def _build_server_hello(
    *,
    legacy_version: int,
    cipher_suite: int,
    negotiated_tls13_version: int | None = None,
    key_share_group: int | None = None,
) -> bytes:
    server_random = bytes(reversed(range(32)))
    session_id = b""
    exts: list[bytes] = []
    if negotiated_tls13_version is not None:
        exts.append(_tls_ext(0x002B, struct.pack("!H", negotiated_tls13_version)))
    if key_share_group is not None:
        key_bytes = b"\xBB" * 32
        exts.append(_tls_ext(0x0033, struct.pack("!HH", key_share_group, len(key_bytes)) + key_bytes))

    ext_block = b"".join(exts)
    body = (
        struct.pack("!H", legacy_version)
        + server_random
        + struct.pack("!B", len(session_id))
        + session_id
        + struct.pack("!H", cipher_suite)
        + b"\x00"
    )
    if ext_block:
        body += struct.pack("!H", len(ext_block)) + ext_block
    return _tls_record(22, min(legacy_version, 0x0303), _tls_handshake(2, body))


def _der_tlv(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 0x80:
        len_bytes = bytes([length])
    elif length < 0x100:
        len_bytes = bytes([0x81, length])
    else:
        len_bytes = bytes([0x82, (length >> 8) & 0xFF, length & 0xFF])
    return bytes([tag]) + len_bytes + content


def _der_seq(*items: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def _der_set(*items: bytes) -> bytes:
    return _der_tlv(0x31, b"".join(items))


def _build_synthetic_x509_der(
    *,
    cn: str,
    issuer_cn: str,
    not_before_utc: str,
    not_after_utc: str,
) -> bytes:
    """Build a minimal deterministic X.509 v3 DER certificate for S05 TLS 1.2 testing."""
    oid_cn = _der_tlv(0x06, b"\x55\x04\x03")
    oid_sha256_rsa = _der_tlv(0x06, b"\x2A\x86\x48\x86\xF7\x0D\x01\x01\x0B")
    oid_rsa_enc = _der_tlv(0x06, b"\x2A\x86\x48\x86\xF7\x0D\x01\x01\x01")
    null_param = _der_tlv(0x05, b"")
    alg_id = _der_seq(oid_sha256_rsa, null_param)

    def _name(name_cn: str) -> bytes:
        attr = _der_seq(oid_cn, _der_tlv(0x0C, name_cn.encode("utf-8")))
        return _der_seq(_der_set(attr))

    validity = _der_seq(
        _der_tlv(0x17, not_before_utc.encode("ascii")),
        _der_tlv(0x17, not_after_utc.encode("ascii")),
    )
    spki = _der_seq(
        _der_seq(oid_rsa_enc, null_param),
        _der_tlv(0x03, b"\x00\x30\x05\x02\x01\x01\x02\x00"),
    )
    tbs = _der_seq(
        _der_tlv(0xA0, _der_tlv(0x02, b"\x02")),  # v3
        _der_tlv(0x02, b"\x01\x02\x03"),  # serial
        alg_id,
        _name(issuer_cn),
        validity,
        _name(cn),
        spki,
    )
    sig_val = _der_tlv(0x03, b"\x00" + b"\x55" * 32)
    return _der_seq(tbs, alg_id, sig_val)


def _build_tls_certificate_record(cert_der: bytes) -> bytes:
    cert_entry = len(cert_der).to_bytes(3, "big") + cert_der
    cert_list = len(cert_entry).to_bytes(3, "big") + cert_entry
    return _tls_record(22, 0x0303, _tls_handshake(11, cert_list))


def _build_tcp_conversation(
    *,
    client_ip: str,
    server_ip: str,
    client_port: int,
    server_port: int,
    exchanges: list[tuple[str, bytes]],
) -> bytes:
    """Build deterministic TCP handshake + bidirectional payload frames into PCAP bytes."""
    c_seq = 1000
    s_seq = 5000
    ip_id = 1
    frames: list[tuple[int, int, bytes]] = []
    tick = 0

    def _add(direction: str, flags: int, payload: bytes) -> None:
        nonlocal c_seq, s_seq, ip_id, tick
        tick += 10_000
        ts_sec = BASE_TS_SEC + (tick // 1_000_000)
        ts_usec = tick % 1_000_000
        if direction == "c2s":
            frame = _eth_ipv4_tcp_frame(
                src_ip=client_ip,
                dst_ip=server_ip,
                src_port=client_port,
                dst_port=server_port,
                seq=c_seq,
                ack=s_seq,
                flags=flags,
                payload=payload,
                ip_id=ip_id,
            )
            c_seq += max(len(payload), 1 if (flags & 0x03) else 0)
        else:
            frame = _eth_ipv4_tcp_frame(
                src_ip=server_ip,
                dst_ip=client_ip,
                src_port=server_port,
                dst_port=client_port,
                seq=s_seq,
                ack=c_seq,
                flags=flags,
                payload=payload,
                ip_id=ip_id,
            )
            s_seq += max(len(payload), 1 if (flags & 0x03) else 0)
        ip_id += 1
        frames.append((ts_sec, ts_usec, frame))

    # 3-way TCP handshake
    _add("c2s", 0x02, b"")  # SYN
    _add("s2c", 0x12, b"")  # SYN-ACK
    _add("c2s", 0x10, b"")  # ACK

    for direction, payload in exchanges:
        _add(direction, 0x18, payload)  # PSH-ACK

    # FIN teardown
    _add("c2s", 0x11, b"")
    _add("s2c", 0x11, b"")
    return _build_pcap(frames)


def generate_all_scenarios(
    captures_dir: Path = CAPTURES_DIR,
    manifest_path: Path = MANIFEST_PATH,
) -> dict[str, Any]:
    """Generate S01-S05 synthetic PCAPs and write sprint1_manifest.json."""
    captures_dir.mkdir(parents=True, exist_ok=True)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)

    s01_bytes = _build_tcp_conversation(
        client_ip="172.28.0.10",
        server_ip="172.28.0.20",
        client_port=51001,
        server_port=587,
        exchanges=[
            ("s2c", b"220 mail.cipheriq.test ESMTP Postfix\r\n"),
            ("c2s", b"EHLO alice.cipheriq.test\r\n"),
            ("s2c", b"250-mail.cipheriq.test\r\n250-STARTTLS\r\n250 OK\r\n"),
            ("c2s", b"STARTTLS\r\n"),
            ("s2c", b"220 2.0.0 Ready to start TLS\r\n"),
            (
                "c2s",
                _build_client_hello(
                    legacy_version=0x0303,
                    cipher_suites=[0x1302, 0x1301, 0xC030],
                    supported_versions=[0x0304, 0x0303],
                    supported_groups=[0x001D, 0x0017],
                    key_share_group=0x001D,
                ),
            ),
            (
                "s2c",
                _build_server_hello(
                    legacy_version=0x0303,
                    cipher_suite=0x1302,
                    negotiated_tls13_version=0x0304,
                    key_share_group=0x001D,
                )
                + _tls_record(23, 0x0303, b"\x99" * 48),
            ),
        ],
    )

    s02_bytes = _build_tcp_conversation(
        client_ip="172.28.0.11",
        server_ip="172.28.0.21",
        client_port=51002,
        server_port=25,
        exchanges=[
            ("s2c", b"220 relay-plain.cipheriq.test ESMTP\r\n"),
            ("c2s", b"EHLO alice.cipheriq.test\r\n"),
            ("s2c", b"250-relay-plain.cipheriq.test\r\n250 SIZE 10485760\r\n"),
            ("c2s", b"MAIL FROM:<alice@cipheriq.test>\r\n"),
            ("s2c", b"250 2.1.0 Ok\r\n"),
            ("c2s", b"RCPT TO:<bob@cipheriq.test>\r\n"),
            ("s2c", b"250 2.1.5 Ok\r\n"),
            ("c2s", b"DATA\r\n"),
            ("s2c", b"354 End data with <CR><LF>.<CR><LF>\r\n"),
            ("c2s", b"Subject: Confidential Lab Test\r\n\r\nSensitive synthetic secret body.\r\n.\r\n"),
            ("s2c", b"250 2.0.0 Ok: queued\r\n"),
        ],
    )

    s03_bytes = _build_tcp_conversation(
        client_ip="172.28.0.12",
        server_ip="172.28.0.22",
        client_port=51003,
        server_port=587,
        exchanges=[
            ("s2c", b"220 legacy.cipheriq.test ESMTP\r\n"),
            ("c2s", b"EHLO alice.cipheriq.test\r\n"),
            ("s2c", b"250-legacy.cipheriq.test\r\n250 STARTTLS\r\n"),
            ("c2s", b"STARTTLS\r\n"),
            ("s2c", b"220 Ready to start TLS\r\n"),
            (
                "c2s",
                _build_client_hello(
                    legacy_version=0x0301,
                    cipher_suites=[0x000A, 0x002F],
                    supported_versions=[],
                    supported_groups=[0x0017],
                    key_share_group=None,
                ),
            ),
            (
                "s2c",
                _build_server_hello(
                    legacy_version=0x0301,
                    cipher_suite=0x000A,  # TLS_RSA_WITH_3DES_EDE_CBC_SHA
                ),
            ),
        ],
    )

    s04_bytes = _build_tcp_conversation(
        client_ip="172.28.0.13",
        server_ip="172.28.0.23",
        client_port=51004,
        server_port=587,
        exchanges=[
            ("s2c", b"220 mail-noupgrade.cipheriq.test ESMTP\r\n"),
            ("c2s", b"EHLO alice.cipheriq.test\r\n"),
            ("s2c", b"250-mail-noupgrade.cipheriq.test\r\n250-STARTTLS\r\n250 OK\r\n"),
            ("c2s", b"MAIL FROM:<alice@cipheriq.test>\r\n"),
            ("s2c", b"250 2.1.0 Ok\r\n"),
            ("c2s", b"RCPT TO:<bob@cipheriq.test>\r\n"),
            ("s2c", b"250 2.1.5 Ok\r\n"),
        ],
    )

    expired_cert_der = _build_synthetic_x509_der(
        cn="untrusted.cipheriq.test",
        issuer_cn="untrusted.cipheriq.test",
        not_before_utc="190101000000Z",
        not_after_utc="200101000000Z",
    )
    s05_bytes = _build_tcp_conversation(
        client_ip="172.28.0.14",
        server_ip="172.28.0.24",
        client_port=51005,
        server_port=587,
        exchanges=[
            ("s2c", b"220 untrusted.cipheriq.test ESMTP\r\n"),
            ("c2s", b"EHLO alice.cipheriq.test\r\n"),
            ("s2c", b"250-untrusted.cipheriq.test\r\n250 STARTTLS\r\n"),
            ("c2s", b"STARTTLS\r\n"),
            ("s2c", b"220 Ready to start TLS\r\n"),
            (
                "c2s",
                _build_client_hello(
                    legacy_version=0x0303,
                    cipher_suites=[0xC030, 0xC02F],
                    supported_versions=[0x0303],
                    supported_groups=[0x0017],
                    key_share_group=None,
                    sni_host="mail.cipheriq.test",
                ),
            ),
            (
                "s2c",
                _build_server_hello(
                    legacy_version=0x0303,
                    cipher_suite=0xC030,  # TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
                )
                + _build_tls_certificate_record(expired_cert_der),
            ),
        ],
    )

    scenarios = [
        {
            "scenario_id": "S01",
            "filename": "s01_tls13_classical.pcap",
            "data": s01_bytes,
            "description": "SMTP STARTTLS with TLS 1.3 and classical X25519 key share",
            "expected_rules": ["KEX_CLASSICAL", "OBSERVABILITY_GAP"],
            "expected_protocol": "SMTP+STARTTLS",
            "split": "validation",
        },
        {
            "scenario_id": "S02",
            "filename": "s02_plaintext_smtp.pcap",
            "data": s02_bytes,
            "description": "Controlled plaintext SMTP mail session",
            "expected_rules": ["MAIL_PLAINTEXT", "UPGRADE_MISSING"],
            "expected_protocol": "SMTP",
            "split": "validation",
        },
        {
            "scenario_id": "S03",
            "filename": "s03_deprecated_tls10.pcap",
            "data": s03_bytes,
            "description": "SMTP STARTTLS with deprecated TLS 1.0 and static RSA 3DES cipher",
            "expected_rules": ["TLS_DEPRECATED", "TLS_WEAK_CIPHER", "KEX_NO_FS", "KEX_CLASSICAL"],
            "expected_protocol": "SMTP+STARTTLS",
            "split": "validation",
        },
        {
            "scenario_id": "S04",
            "filename": "s04_missing_starttls.pcap",
            "data": s04_bytes,
            "description": "Server advertises STARTTLS but client continues without upgrading",
            "expected_rules": ["UPGRADE_MISSING", "MAIL_PLAINTEXT"],
            "expected_protocol": "SMTP",
            "split": "test",
        },
        {
            "scenario_id": "S05",
            "filename": "s05_untrusted_cert.pcap",
            "data": s05_bytes,
            "description": "SMTP STARTTLS TLS 1.2 with visible expired self-signed certificate",
            "expected_rules": ["CERT_INVALID", "KEX_CLASSICAL"],
            "expected_protocol": "SMTP+STARTTLS",
            "split": "test",
        },
    ]

    manifest_entries: list[dict[str, Any]] = []
    for item in scenarios:
        out_file = captures_dir / item["filename"]
        out_file.write_bytes(item["data"])
        digest = hashlib.sha256(item["data"]).hexdigest()
        manifest_entries.append(
            {
                "scenario_id": item["scenario_id"],
                "filename": item["filename"],
                "sha256": digest,
                "size_bytes": len(item["data"]),
                "description": item["description"],
                "expected_protocol": item["expected_protocol"],
                "expected_rules": item["expected_rules"],
                "split": item["split"],
            }
        )

    manifest = {
        "generator_version": GENERATOR_VERSION,
        "base_timestamp_utc": BASE_TS_SEC,
        "topology": "cipheriq_lab (isolated synthetic .test endpoints)",
        "scenarios": manifest_entries,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


if __name__ == "__main__":
    result = generate_all_scenarios()
    print(f"Generated {len(result['scenarios'])} scenarios -> {MANIFEST_PATH}")
