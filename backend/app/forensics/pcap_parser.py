"""Deterministic PCAP/PCAPNG, TCP stream, SMTP/IMAP/POP3, and TLS handshake parser."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
import socket
import struct
from typing import Any

from app.core.errors import AppError
from app.tls_audit.iana_registry import (
    lookup_cipher_suite,
    lookup_named_group,
    lookup_tls_version,
)

PCAP_MAGIC_LE = b"\xd4\xc3\xb2\xa1"
PCAP_MAGIC_BE = b"\xa1\xb2\xc3\xd4"
PCAP_NANO_LE = b"\x4d\x3c\xb2\xa1"
PCAP_NANO_BE = b"\xa1\xb2\x3c\x4d"
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_STARTTLS_COMMAND = re.compile(r"^(?:[A-Z][A-Z0-9.]* )?(?:STARTTLS|STLS)$")  # "250 STARTTLS" is a server line

SUPPORTED_MAGIC_HEADERS = (
    PCAP_MAGIC_LE,
    PCAP_MAGIC_BE,
    PCAP_NANO_LE,
    PCAP_NANO_BE,
    PCAPNG_MAGIC,
)


@dataclass
class ParsedPacket:
    packet_num: int
    ts: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    seq: int
    flags: int
    payload: bytes


@dataclass
class ParsedSession:
    stream_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    visibility: str
    observed_at: datetime
    packet_numbers: list[int] = field(default_factory=list)
    tls_fields: dict[str, Any] = field(default_factory=dict)


def validate_capture_magic(data: bytes) -> str:
    """Verify PCAP or PCAPNG magic header; raise AppError(400) if invalid."""
    if len(data) < 24:
        raise AppError(
            status_code=400,
            code="INVALID_CAPTURE_FORMAT",
            message="Capture file is too short to contain a valid PCAP/PCAPNG header",
        )
    magic = data[:4]
    if magic in (PCAP_MAGIC_LE, PCAP_MAGIC_BE, PCAP_NANO_LE, PCAP_NANO_BE):
        return "pcap"
    if magic == PCAPNG_MAGIC:
        return "pcapng"
    raise AppError(
        status_code=400,
        code="INVALID_CAPTURE_FORMAT",
        message="Unsupported file signature; expected .pcap or .pcapng capture",
    )


def _iter_pcap_records(data: bytes) -> tuple[bool, list[tuple[datetime, bytes]]]:
    magic = data[:4]
    endian = "<" if magic in (PCAP_MAGIC_LE, PCAP_NANO_LE) else ">"
    is_nano = magic in (PCAP_NANO_LE, PCAP_NANO_BE)
    _magic, _maj, _min, _tz, _sig, _snap, linktype = struct.unpack(f"{endian}IHHIIII", data[:24])
    if linktype != 1:
        # Still allow Ethernet; flag non-Ethernet cleanly
        raise AppError(
            status_code=400,
            code="UNSUPPORTED_LINKTYPE",
            message=f"Unsupported PCAP linktype {linktype}; expected LINKTYPE_ETHERNET (1)",
        )

    offset = 24
    records: list[tuple[datetime, bytes]] = []
    truncated = False
    while offset < len(data):
        if offset + 16 > len(data):
            truncated = True
            break
        ts_sec, ts_sub, incl_len, _orig_len = struct.unpack(
            f"{endian}IIII", data[offset : offset + 16]
        )
        offset += 16
        if offset + incl_len > len(data):
            truncated = True
            break
        usec = ts_sub // 1000 if is_nano else ts_sub
        ts = datetime.fromtimestamp(ts_sec + (usec / 1_000_000), tz=timezone.utc)
        records.append((ts, data[offset : offset + incl_len]))
        offset += incl_len
    return truncated, records


def _iter_pcapng_records(data: bytes) -> tuple[bool, list[tuple[datetime, bytes]]]:
    offset = 0
    records: list[tuple[datetime, bytes]] = []
    truncated = False
    while offset + 12 <= len(data):
        block_type, block_len = struct.unpack("<II", data[offset : offset + 8])
        if block_len < 12 or offset + block_len > len(data):
            truncated = True
            break
        body = data[offset + 8 : offset + block_len - 4]
        if block_type == 0x00000006 and len(body) >= 20:
            _iface_id, ts_hi, ts_lo, cap_len, _orig_len = struct.unpack("<IIIII", body[:20])
            ts_us = (ts_hi << 32) | ts_lo
            ts = datetime.fromtimestamp(ts_us / 1_000_000, tz=timezone.utc)
            frame = body[20 : 20 + cap_len]
            if len(frame) == cap_len:
                records.append((ts, frame))
            else:
                truncated = True
        offset += block_len
    return truncated, records


def _parse_ipv4_tcp(packet_num: int, ts: datetime, frame: bytes) -> ParsedPacket | None:
    if len(frame) < 14:
        return None
    eth_type = struct.unpack("!H", frame[12:14])[0]
    eth_offset = 14
    if eth_type == 0x8100 and len(frame) >= 18:
        eth_type = struct.unpack("!H", frame[16:18])[0]
        eth_offset = 18
    if eth_type != 0x0800 or len(frame) < eth_offset + 20:
        return None

    ip_hdr = frame[eth_offset:]
    ihl = (ip_hdr[0] & 0x0F) * 4
    proto = ip_hdr[9]
    total_len = struct.unpack("!H", ip_hdr[2:4])[0]
    if proto != 6 or ihl < 20 or len(ip_hdr) < ihl + 20:
        return None

    src_ip = socket.inet_ntoa(ip_hdr[12:16])
    dst_ip = socket.inet_ntoa(ip_hdr[16:20])
    tcp_seg = ip_hdr[ihl : min(total_len, len(ip_hdr))]
    if len(tcp_seg) < 20:
        return None

    src_port, dst_port, seq, _ack, data_off_flags = struct.unpack("!HHIIH", tcp_seg[:14])
    tcp_hdr_len = ((data_off_flags >> 12) & 0x0F) * 4
    flags = data_off_flags & 0x3F
    if tcp_hdr_len < 20 or len(tcp_seg) < tcp_hdr_len:
        return None
    payload = tcp_seg[tcp_hdr_len:]
    return ParsedPacket(
        packet_num=packet_num,
        ts=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        seq=seq,
        flags=flags,
        payload=payload,
    )


def _read_asn1_tl(buf: bytes, offset: int) -> tuple[int, int, int]:
    tag = buf[offset]
    offset += 1
    length = buf[offset]
    offset += 1
    if length & 0x80:
        num_bytes = length & 0x7F
        length = int.from_bytes(buf[offset : offset + num_bytes], "big")
        offset += num_bytes
    return tag, length, offset


def _extract_x509_cn(name_der: bytes) -> str | None:
    oid_cn = b"\x55\x04\x03"
    idx = name_der.find(oid_cn)
    if idx == -1:
        return None
    val_off = idx + len(oid_cn)
    if val_off + 2 >= len(name_der):
        return None
    _tag, length, start = _read_asn1_tl(name_der, val_off)
    return name_der[start : start + length].decode("utf-8", errors="replace")


def _parse_asn1_time(tag: int, raw: bytes) -> datetime | None:
    text = raw.decode("ascii", errors="ignore")
    try:
        if tag == 0x17 and len(text) >= 13:  # UTCTime YYMMDDHHMMSSZ
            yy = int(text[:2])
            year = 1900 + yy if yy >= 50 else 2000 + yy
            return datetime(
                year,
                int(text[2:4]),
                int(text[4:6]),
                int(text[6:8]),
                int(text[8:10]),
                int(text[10:12]),
                tzinfo=timezone.utc,
            )
        if tag == 0x18 and len(text) >= 15:  # GeneralizedTime YYYYMMDDHHMMSSZ
            return datetime(
                int(text[:4]),
                int(text[4:6]),
                int(text[6:8]),
                int(text[8:10]),
                int(text[10:12]),
                int(text[12:14]),
                tzinfo=timezone.utc,
            )
    except ValueError:
        return None
    return None


def _inspect_x509_der(cert_der: bytes, sni_host: str | None) -> dict[str, Any]:
    """Extract subject/issuer CN and validity window from DER certificate bytes."""
    errors: list[str] = []
    subject_cn: str | None = None
    issuer_cn: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None

    try:
        _t, cert_len, cert_start = _read_asn1_tl(cert_der, 0)
        cert_body = cert_der[cert_start : cert_start + cert_len]
        _t, tbs_len, tbs_start = _read_asn1_tl(cert_body, 0)
        tbs = cert_body[tbs_start : tbs_start + tbs_len]

        pos = 0
        # Optional explicit version [0]
        if tbs[pos] == 0xA0:
            _t, v_len, v_start = _read_asn1_tl(tbs, pos)
            pos = v_start + v_len
        # Serial
        _t, ser_len, ser_start = _read_asn1_tl(tbs, pos)
        pos = ser_start + ser_len
        # Signature Alg
        _t, alg_len, alg_start = _read_asn1_tl(tbs, pos)
        pos = alg_start + alg_len
        # Issuer
        _t, iss_len, iss_start = _read_asn1_tl(tbs, pos)
        issuer_der = tbs[iss_start : iss_start + iss_len]
        issuer_cn = _extract_x509_cn(issuer_der)
        pos = iss_start + iss_len
        # Validity
        _t, val_len, val_start = _read_asn1_tl(tbs, pos)
        val_der = tbs[val_start : val_start + val_len]
        t1, l1, s1 = _read_asn1_tl(val_der, 0)
        not_before = _parse_asn1_time(t1, val_der[s1 : s1 + l1])
        t2, l2, s2 = _read_asn1_tl(val_der, s1 + l1)
        not_after = _parse_asn1_time(t2, val_der[s2 : s2 + l2])
        pos = val_start + val_len
        # Subject
        _t, sub_len, sub_start = _read_asn1_tl(tbs, pos)
        subject_der = tbs[sub_start : sub_start + sub_len]
        subject_cn = _extract_x509_cn(subject_der)
    except Exception:
        errors.append("malformed_der_certificate")

    now = datetime.now(timezone.utc)
    if not_after is not None and not_after < now:
        errors.append("certificate_expired")
    if not_before is not None and not_before > now:
        errors.append("certificate_not_yet_valid")
    if issuer_cn and subject_cn and issuer_cn == subject_cn:
        errors.append("self_signed_untrusted_issuer")
    if sni_host and subject_cn and subject_cn != sni_host:
        errors.append("hostname_mismatch")

    return {
        "cert_status": "invalid" if errors else "verified",
        "cert_errors": errors,
        "cert_subject_cn": subject_cn,
        "cert_issuer_cn": issuer_cn,
        "cert_not_before": not_before.isoformat() if not_before else None,
        "cert_not_after": not_after.isoformat() if not_after else None,
    }


def _parse_tls_extensions(ext_bytes: bytes, is_server: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    pos = 0
    while pos + 4 <= len(ext_bytes):
        ext_type, ext_len = struct.unpack("!HH", ext_bytes[pos : pos + 4])
        pos += 4
        body = ext_bytes[pos : pos + ext_len]
        pos += ext_len
        if ext_type == 0x0000 and not is_server and len(body) >= 5:
            # SNI
            _list_len, name_type, name_len = struct.unpack("!HBH", body[:5])
            if name_type == 0:
                out["sni"] = body[5 : 5 + name_len].decode("ascii", errors="ignore")
        elif ext_type == 0x000A and not is_server and len(body) >= 2:
            list_len = struct.unpack("!H", body[:2])[0]
            out["supported_groups"] = [
                struct.unpack("!H", body[i : i + 2])[0]
                for i in range(2, min(2 + list_len, len(body)), 2)
            ]
        elif ext_type == 0x002B:
            if is_server and len(body) >= 2:
                out["supported_version"] = struct.unpack("!H", body[:2])[0]
            elif not is_server and len(body) >= 1:
                v_len = body[0]
                out["supported_versions"] = [
                    struct.unpack("!H", body[i : i + 2])[0]
                    for i in range(1, min(1 + v_len, len(body)), 2)
                ]
        elif ext_type == 0x0033:
            if is_server and len(body) >= 4:
                out["key_share_group"] = struct.unpack("!H", body[:2])[0]
            elif not is_server and len(body) >= 6:
                list_len = struct.unpack("!H", body[:2])[0]
                offered_ks: list[int] = []
                idx = 2
                end = min(2 + list_len, len(body))
                while idx + 4 <= end:
                    grp, klen = struct.unpack("!HH", body[idx : idx + 4])
                    offered_ks.append(grp)
                    idx += 4 + klen
                out["offered_key_share_groups"] = offered_ks
    return out


def _parse_tls_stream(raw_tls: bytes) -> dict[str, Any]:
    """Extract ClientHello, ServerHello, and visible TLS 1.2 Certificate metadata."""
    result: dict[str, Any] = {
        "tls_observed": False,
        "tls_version_code": None,
        "tls_version": None,
        "cipher_suite_code": None,
        "cipher_suite": None,
        "negotiated_group_code": None,
        "negotiated_group": None,
        "offered_groups_codes": [],
        "offered_ciphers": [],
        "sni": None,
        "cert_status": "unknown",
        "cert_errors": [],
        "cert_subject_cn": None,
        "cert_issuer_cn": None,
        "unknown_fields": [],
    }
    pos = 0
    while pos + 5 <= len(raw_tls):
        content_type, _rec_ver, rec_len = struct.unpack("!BHH", raw_tls[pos : pos + 5])
        pos += 5
        if pos + rec_len > len(raw_tls):
            result["unknown_fields"].append("truncated_tls_record")
            break
        fragment = raw_tls[pos : pos + rec_len]
        pos += rec_len
        if content_type != 22:
            continue

        result["tls_observed"] = True
        hs_pos = 0
        while hs_pos + 4 <= len(fragment):
            hs_type = fragment[hs_pos]
            hs_len = int.from_bytes(fragment[hs_pos + 1 : hs_pos + 4], "big")
            hs_pos += 4
            hs_body = fragment[hs_pos : hs_pos + hs_len]
            hs_pos += hs_len

            if hs_type == 1 and len(hs_body) >= 38:  # ClientHello
                sid_len = hs_body[34]
                idx = 35 + sid_len
                cs_len = struct.unpack("!H", hs_body[idx : idx + 2])[0]
                idx += 2
                result["offered_ciphers"] = [
                    struct.unpack("!H", hs_body[i : i + 2])[0]
                    for i in range(idx, idx + cs_len, 2)
                ]
                idx += cs_len
                comp_len = hs_body[idx]
                idx += 1 + comp_len
                if idx + 2 <= len(hs_body):
                    ext_len = struct.unpack("!H", hs_body[idx : idx + 2])[0]
                    exts = _parse_tls_extensions(
                        hs_body[idx + 2 : idx + 2 + ext_len], is_server=False
                    )
                    result["sni"] = exts.get("sni")
                    result["offered_groups_codes"] = exts.get("supported_groups", [])

            elif hs_type == 2 and len(hs_body) >= 38:  # ServerHello
                legacy_ver = struct.unpack("!H", hs_body[:2])[0]
                sid_len = hs_body[34]
                idx = 35 + sid_len
                cipher_code = struct.unpack("!H", hs_body[idx : idx + 2])[0]
                idx += 3  # cipher(2) + compression(1)
                exts: dict[str, Any] = {}
                if idx + 2 <= len(hs_body):
                    ext_len = struct.unpack("!H", hs_body[idx : idx + 2])[0]
                    exts = _parse_tls_extensions(
                        hs_body[idx + 2 : idx + 2 + ext_len], is_server=True
                    )
                ver_code = exts.get("supported_version", legacy_ver)
                ver_info = lookup_tls_version(ver_code)
                cipher_info = lookup_cipher_suite(cipher_code)
                grp_code = exts.get("key_share_group")
                if grp_code is None and result["offered_groups_codes"]:
                    grp_code = result["offered_groups_codes"][0]
                grp_info = lookup_named_group(grp_code)

                result["tls_version_code"] = ver_code
                result["tls_version"] = ver_info.name if ver_info else f"0x{ver_code:04x}"
                result["cipher_suite_code"] = cipher_code
                result["cipher_suite"] = (
                    cipher_info.name if cipher_info else f"0x{cipher_code:04x}"
                )
                result["negotiated_group_code"] = grp_code
                result["negotiated_group"] = grp_info.name if grp_info else None

            elif hs_type == 11 and len(hs_body) >= 6:  # Certificate (TLS <= 1.2)
                _total_len = int.from_bytes(hs_body[:3], "big")
                first_len = int.from_bytes(hs_body[3:6], "big")
                cert_der = hs_body[6 : 6 + first_len]
                cert_info = _inspect_x509_der(cert_der, result.get("sni"))
                result.update(cert_info)

    if result["tls_observed"] and result["tls_version"] == "TLSv1.3":
        if result["cert_status"] == "unknown":
            result["unknown_fields"].extend(["server_certificate", "application_payload"])
            result["unknown_reason"] = (
                "Passive capture cannot inspect encrypted TLS 1.3 server certificate or payload"
            )
    elif result["tls_observed"] and result["cert_status"] == "unknown":
        result["unknown_fields"].append("server_certificate")
        result["unknown_reason"] = "Server certificate message not observed in capture"

    return result


def _ms_between(start: datetime | None, end: datetime | None) -> float | None:
    if start is None or end is None:
        return None
    return round(max((end - start).total_seconds() * 1000.0, 0.0), 3)


def _compute_flow_stats(
    pkts: list[ParsedPacket], client_ip: str, client_port: int
) -> dict[str, Any]:
    """Metadata-only timing/volume statistics for the M04 anomaly engine.

    Never stores payload bytes: only counts, flags and millisecond deltas. A value is
    None when the capture does not show the event (e.g. no SYN captured), so the ML
    feature extractor can mark it missing instead of guessing.
    """
    ordered = sorted(pkts, key=lambda p: (p.ts, p.packet_num))
    syn_ts = next(
        (p.ts for p in ordered if (p.flags & 0x02) and not (p.flags & 0x10)), None
    )
    synack_ts = next(
        (p.ts for p in ordered if (p.flags & 0x02) and (p.flags & 0x10)), None
    )

    def _is_c2s(p: ParsedPacket) -> bool:
        return p.src_ip == client_ip and p.src_port == client_port

    client_hello_ts: datetime | None = None
    server_hello_ts: datetime | None = None
    starttls_ts: datetime | None = None
    tls_alert = False
    seen_segments: set[tuple[bool, int, int]] = set()
    retransmissions = 0
    payload_packets = 0
    c2s_packets = 0
    for p in ordered:
        c2s = _is_c2s(p)
        c2s_packets += 1 if c2s else 0
        pl = p.payload
        if not pl:
            continue
        payload_packets += 1
        key = (c2s, p.seq, len(pl))
        if key in seen_segments:
            retransmissions += 1
            continue
        seen_segments.add(key)
        if len(pl) >= 6 and pl[1] == 3:
            if pl[0] == 22 and pl[5] == 1 and c2s and client_hello_ts is None:
                client_hello_ts = p.ts
            elif pl[0] == 22 and pl[5] == 2 and not c2s and server_hello_ts is None:
                server_hello_ts = p.ts
            elif pl[0] == 21:
                tls_alert = True
        if (
            c2s
            and starttls_ts is None
            and _STARTTLS_COMMAND.match(pl.strip().decode("ascii", errors="ignore").upper())
        ):
            starttls_ts = p.ts

    gaps = [
        (b.ts - a.ts).total_seconds() * 1000.0 for a, b in zip(ordered, ordered[1:])
    ]
    iat_mean = sum(gaps) / len(gaps) if gaps else None
    iat_std = None
    if gaps and len(gaps) > 1 and iat_mean is not None:
        iat_std = (sum((g - iat_mean) ** 2 for g in gaps) / (len(gaps) - 1)) ** 0.5

    return {
        "schema": "flow-stats/1",
        "tcp_rtt_ms": _ms_between(syn_ts, synack_ts),
        "tls_handshake_ms": _ms_between(client_hello_ts, server_hello_ts),
        "starttls_upgrade_ms": _ms_between(starttls_ts, client_hello_ts),
        "duration_ms": _ms_between(ordered[0].ts, ordered[-1].ts) if ordered else None,
        "iat_mean_ms": round(iat_mean, 3) if iat_mean is not None else None,
        "iat_std_ms": round(iat_std, 3) if iat_std is not None else None,
        "c2s_packets": c2s_packets,
        "s2c_packets": len(ordered) - c2s_packets,
        "payload_packets": payload_packets,
        "retransmissions": retransmissions,
        "rst_seen": any(p.flags & 0x04 for p in ordered),
        "fin_seen": any(p.flags & 0x01 for p in ordered),
        "syn_observed": syn_ts is not None,
        "client_hello_observed": client_hello_ts is not None,
        "server_hello_observed": server_hello_ts is not None,
        "tls_alert_seen": tls_alert,
    }


def parse_pcap_bytes(data: bytes) -> list[ParsedSession]:
    """Deterministically parse PCAP/PCAPNG bytes into deduplicated ParsedSession objects."""
    kind = validate_capture_magic(data)
    truncated, raw_records = (
        _iter_pcap_records(data) if kind == "pcap" else _iter_pcapng_records(data)
    )

    streams: dict[str, list[ParsedPacket]] = {}
    for pkt_num, (ts, frame) in enumerate(raw_records, start=1):
        pkt = _parse_ipv4_tcp(pkt_num, ts, frame)
        if pkt is None:
            continue
        ep_a = (pkt.src_ip, pkt.src_port)
        ep_b = (pkt.dst_ip, pkt.dst_port)
        low, high = (ep_a, ep_b) if ep_a <= ep_b else (ep_b, ep_a)
        stream_id = f"{low[0]}:{low[1]}-{high[0]}:{high[1]}"
        streams.setdefault(stream_id, []).append(pkt)

    sessions: list[ParsedSession] = []
    for stream_id, pkts in streams.items():
        # Identify client -> server via SYN without ACK; fallback to higher ephemeral port
        syn_pkts = [p for p in pkts if (p.flags & 0x02) and not (p.flags & 0x10)]
        if syn_pkts:
            client_ip, client_port = syn_pkts[0].src_ip, syn_pkts[0].src_port
            server_ip, server_port = syn_pkts[0].dst_ip, syn_pkts[0].dst_port
        else:
            p0 = pkts[0]
            if p0.src_port >= p0.dst_port:
                client_ip, client_port, server_ip, server_port = (
                    p0.src_ip,
                    p0.src_port,
                    p0.dst_ip,
                    p0.dst_port,
                )
            else:
                client_ip, client_port, server_ip, server_port = (
                    p0.dst_ip,
                    p0.dst_port,
                    p0.src_ip,
                    p0.src_port,
                )

        # Reassemble ordered payloads per direction (deterministic packet order + seq tie-break)
        c2s_pkts = sorted(
            [p for p in pkts if p.src_ip == client_ip and p.src_port == client_port and p.payload],
            key=lambda p: (p.seq, p.packet_num),
        )
        s2c_pkts = sorted(
            [p for p in pkts if p.src_ip == server_ip and p.src_port == server_port and p.payload],
            key=lambda p: (p.seq, p.packet_num),
        )
        ordered_payload_pkts = sorted(
            [p for p in pkts if p.payload], key=lambda p: p.packet_num
        )

        # Scan clear prefix up to STARTTLS / STLS or first TLS record byte 0x16
        tls_chunks: list[bytes] = []
        clear_chunks: list[bytes] = []
        in_tls = False
        for pkt in ordered_payload_pkts:
            payload = pkt.payload
            if not in_tls and len(payload) >= 5 and payload[0] == 22 and payload[1] == 3:
                in_tls = True
            if in_tls:
                tls_chunks.append(payload)
            else:
                clear_chunks.append(payload)

        clear_text = b"".join(clear_chunks).decode("ascii", errors="ignore")
        upper_clear = clear_text.upper()

        # Classify by the server greeting first (220 / * OK / +OK); keyword scan is the fallback.
        # A bare "STARTTLS" token used to win over IMAP, so IMAP STARTTLS was labelled SMTP.
        first_server_payload = next(
            (
                p.payload
                for p in ordered_payload_pkts
                if p.src_ip == server_ip and p.src_port == server_port
            ),
            b"",
        )
        banner = first_server_payload[:16].decode("ascii", errors="ignore").upper()
        protocol = "TCP"
        if banner.startswith("220"):
            protocol = "SMTP"
        elif banner.startswith("* OK") or banner.startswith("* PREAUTH"):
            protocol = "IMAP"
        elif banner.startswith("+OK"):
            protocol = "POP3"
        elif any(tok in upper_clear for tok in ("220 ", "EHLO ", "HELO ", "MAIL FROM:", "STARTTLS")):
            protocol = "SMTP"
        elif any(tok in upper_clear for tok in ("* OK", "A001 ", "CAPABILITY")):
            protocol = "IMAP"
        elif "+OK" in upper_clear or "STLS" in upper_clear:
            protocol = "POP3"
        elif tls_chunks:
            protocol = "TLS"

        starttls_advertised = "STARTTLS" in upper_clear or "STLS" in upper_clear
        # IMAP tags its commands ("a001 STARTTLS"); SMTP/POP3 send the bare verb.
        starttls_requested = any(
            _STARTTLS_COMMAND.match(line.strip()) for line in upper_clear.splitlines()
        )
        mail_commands_seen = [
            cmd
            for cmd in ("EHLO", "HELO", "STARTTLS", "STLS", "MAIL FROM:", "RCPT TO:", "DATA")
            if cmd in upper_clear
        ]
        plaintext_mail_observed = any(
            cmd in upper_clear for cmd in ("MAIL FROM:", "RCPT TO:", "DATA", "SUBJECT:")
        )

        tls_fields: dict[str, Any] = {
            "tls_observed": False,
            "starttls_advertised": starttls_advertised,
            "starttls_requested": starttls_requested,
            "mail_commands_seen": mail_commands_seen,
            "plaintext_mail_observed": plaintext_mail_observed,
            "packet_count": len(pkts),
            "c2s_bytes": sum(len(p.payload) for p in c2s_pkts),
            "s2c_bytes": sum(len(p.payload) for p in s2c_pkts),
            "truncated": truncated,
            "unknown_fields": [],
            "flow_stats": _compute_flow_stats(pkts, client_ip, client_port),
        }

        if tls_chunks:
            tls_parsed = _parse_tls_stream(b"".join(tls_chunks))
            tls_fields.update(tls_parsed)
            if protocol in {"SMTP", "IMAP", "POP3"} and tls_parsed["tls_observed"]:
                protocol = f"{protocol}+STARTTLS"

        if truncated:
            tls_fields["unknown_fields"].append("truncated_capture")
            tls_fields.setdefault("unknown_reason", "Capture file was truncated mid-stream")

        if tls_fields.get("unknown_fields"):
            visibility = "partial"
        elif tls_fields.get("tls_observed") or mail_commands_seen:
            visibility = "verified"
        else:
            visibility = "unknown"

        sessions.append(
            ParsedSession(
                stream_id=stream_id,
                src_ip=client_ip,
                dst_ip=server_ip,
                src_port=client_port,
                dst_port=server_port,
                protocol=protocol,
                visibility=visibility,
                observed_at=pkts[0].ts,
                packet_numbers=[p.packet_num for p in pkts],
                tls_fields=tls_fields,
            )
        )

    return sessions
