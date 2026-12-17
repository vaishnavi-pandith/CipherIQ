"""Authorized active TLS / STARTTLS probe with scope and SSRF guards (NET-02).

Safety model (docs/specs/forensics.md, threat-model invariants):

* **Scope first.** A target is probed only if its tenant's ``AuthorizedScope`` is unexpired
  *and* every DNS answer for it falls inside both the scope's allowed targets and the
  deployment-wide ``ALLOWED_SCAN_SCOPE``. One out-of-scope answer denies the whole target
  (defeats mixed-answer DNS rebinding).
* **Pinned IP.** The socket connects to the address that was validated, never re-resolving,
  so a DNS change between check and connect cannot redirect the probe.
* **Never-probe ranges.** Cloud metadata, link-local, multicast, unspecified and broadcast
  addresses are refused even if a scope lists them.
* **Mail ports only, no redirects, bounded I/O.** Only SMTP/IMAP/POP3 (STARTTLS or implicit
  TLS) ports; no HTTP is spoken, so there is nothing to redirect; reads are size and time
  capped; no mail command beyond EHLO/CAPABILITY/CAPA/STARTTLS/STLS is ever sent.
* **Honest visibility.** Fields the client runtime cannot observe (e.g. the negotiated key
  exchange group on Python builds without ``SSLSocket.group()``) are reported ``unknown``.

Results are time-stamped probe evidence. They describe the server *now*; they are not
retroactive proof about historical sessions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import re
import socket
import ssl
import time
from typing import Any, Callable, Iterable

from app.core.errors import AppError

PROBE_VERSION = "active-probe/1"

ALLOWED_PORTS: dict[int, tuple[str, str]] = {
    25: ("smtp", "starttls"),
    587: ("smtp", "starttls"),
    465: ("smtp", "implicit"),
    143: ("imap", "starttls"),
    993: ("imap", "implicit"),
    110: ("pop3", "starttls"),
    995: ("pop3", "implicit"),
}

PROFILES: dict[str, str] = {
    "smtp_tls_audit": "Standard modern handshake; records version, cipher, group, certificate",
    "deprecated_acceptance": "Offers only TLS 1.0/1.1 to test whether the server still accepts them",
}

NEVER_PROBE = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "169.254.0.0/16",  # link-local incl. 169.254.169.254 cloud metadata
        "100.100.100.200/32",  # Alibaba metadata
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "fe80::/10",
        "ff00::/8",
        "fd00:ec2::254/128",  # AWS IPv6 metadata
    )
)

_HOSTNAME = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$")
MAX_READ = 8192
CONNECT_TIMEOUT_S = 5.0
IO_TIMEOUT_S = 5.0
TOTAL_BUDGET_S = 15.0

# OpenSSL cipher names -> IANA codes for the suites in tls_audit.iana_registry.
OPENSSL_CIPHER_CODES: dict[str, int] = {
    "TLS_AES_128_GCM_SHA256": 0x1301,
    "TLS_AES_256_GCM_SHA384": 0x1302,
    "TLS_CHACHA20_POLY1305_SHA256": 0x1303,
    "TLS_AES_128_CCM_SHA256": 0x1304,
    "ECDHE-ECDSA-AES128-GCM-SHA256": 0xC02B,
    "ECDHE-ECDSA-AES256-GCM-SHA384": 0xC02C,
    "ECDHE-RSA-AES128-GCM-SHA256": 0xC02F,
    "ECDHE-RSA-AES256-GCM-SHA384": 0xC030,
    "ECDHE-RSA-CHACHA20-POLY1305": 0xCCA8,
    "ECDHE-ECDSA-CHACHA20-POLY1305": 0xCCA9,
    "DHE-RSA-AES128-GCM-SHA256": 0x009E,
    "DHE-RSA-AES256-GCM-SHA384": 0x009F,
    "ECDHE-RSA-AES128-SHA": 0xC013,
    "ECDHE-RSA-AES256-SHA": 0xC014,
    "AES128-SHA": 0x002F,
    "AES256-SHA": 0x0035,
    "DES-CBC3-SHA": 0x000A,
    "RC4-SHA": 0x0005,
    "RC4-MD5": 0x0004,
}
TLS_VERSION_CODES = {"TLSv1": 0x0301, "TLSv1.1": 0x0302, "TLSv1.2": 0x0303, "TLSv1.3": 0x0304}
GROUP_CODES = {
    "x25519mlkem768": 0x11EC,
    "secp256r1mlkem768": 0x11EB,
    "x25519": 0x001D,
    "x448": 0x001E,
    "secp256r1": 0x0017,
    "prime256v1": 0x0017,
    "p-256": 0x0017,
    "secp384r1": 0x0018,
    "p-384": 0x0018,
    "secp521r1": 0x0019,
    "ffdhe2048": 0x0100,
    "ffdhe3072": 0x0101,
}

Resolver = Callable[[str, int], list[str]]
Connector = Callable[[str, int, float], socket.socket]


@dataclass(frozen=True)
class AuthorizedTarget:
    hostname: str
    port: int
    pinned_ip: str
    resolved_ips: tuple[str, ...]
    matched_rule: str
    protocol: str
    tls_mode: str


@dataclass
class ProbeObservation:
    target: AuthorizedTarget
    profile: str
    started_at: str
    completed_at: str = ""
    status: str = "unknown"  # completed | refused | failed
    banner_seen: bool = False
    starttls_advertised: bool | None = None
    starttls_accepted: bool | None = None
    tls_version: str | None = None
    cipher_suite: str | None = None
    negotiated_group: str | None = None
    certificate: dict[str, Any] = field(default_factory=dict)
    unknown_fields: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_version": PROBE_VERSION,
            "target": {
                "hostname": self.target.hostname,
                "port": self.target.port,
                "pinned_ip": self.target.pinned_ip,
                "resolved_ips": list(self.target.resolved_ips),
                "matched_scope_rule": self.target.matched_rule,
                "protocol": self.target.protocol,
                "tls_mode": self.target.tls_mode,
            },
            "profile": self.profile,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "status": self.status,
            "banner_seen": self.banner_seen,
            "starttls_advertised": self.starttls_advertised,
            "starttls_accepted": self.starttls_accepted,
            "tls_version": self.tls_version,
            "cipher_suite": self.cipher_suite,
            "negotiated_group": self.negotiated_group,
            "certificate": self.certificate,
            "unknown_fields": self.unknown_fields,
            "errors": self.errors,
            "duration_ms": round(self.duration_ms, 2),
        }

    def to_tls_fields(self) -> dict[str, Any]:
        """Shape the observation like parser ``tls_fields`` so the same 9 rules evaluate it."""
        version_code = TLS_VERSION_CODES.get(self.tls_version or "")
        group_code = GROUP_CODES.get((self.negotiated_group or "").lower())
        cert = self.certificate
        return {
            "tls_observed": self.tls_version is not None,
            "tls_version_code": version_code,
            "tls_version": self.tls_version,
            "cipher_suite_code": OPENSSL_CIPHER_CODES.get(self.cipher_suite or ""),
            "cipher_suite": self.cipher_suite,
            "negotiated_group_code": group_code,
            "negotiated_group": self.negotiated_group,
            # The probe offers only what it offers; it says nothing about other clients.
            "offered_groups_codes": [group_code] if group_code is not None else [],
            "starttls_advertised": bool(self.starttls_advertised),
            "starttls_requested": bool(self.starttls_accepted is not None),
            "plaintext_mail_observed": False,
            "mail_commands_seen": [],
            "cert_status": cert.get("status", "unknown"),
            "cert_errors": cert.get("errors", []),
            "cert_subject_cn": cert.get("subject_cn"),
            "cert_issuer_cn": cert.get("issuer_cn"),
            "cert_not_after": cert.get("not_after"),
            "unknown_fields": list(self.unknown_fields),
            "unknown_reason": "; ".join(self.unknown_fields) or None,
            "source": "active_probe",
        }


# ------------------------------------------------------------------- scope guard ----------
def _split_rules(entries: Iterable[str]) -> tuple[list[ipaddress._BaseNetwork], list[str]]:
    nets: list[ipaddress._BaseNetwork] = []
    names: list[str] = []
    for raw in entries:
        entry = str(raw).strip().lower()
        if not entry:
            continue
        try:
            nets.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            names.append(entry.rstrip("."))
    return nets, names


def default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def _deny(code: str, message: str) -> AppError:
    return AppError(status_code=403, code=code, message=message)


def authorize_target(
    *,
    hostname: str,
    port: int,
    scope_targets: Iterable[str],
    scope_expires_at: datetime | None,
    global_scope: str,
    resolver: Resolver = default_resolver,
    now: datetime | None = None,
) -> AuthorizedTarget:
    """Resolve and validate one probe target; raise 403 with a precise code if not allowed."""
    now = now or datetime.now(timezone.utc)
    if scope_expires_at is not None:
        expires = scope_expires_at if scope_expires_at.tzinfo else scope_expires_at.replace(tzinfo=timezone.utc)
        if expires <= now:
            raise _deny("SCOPE_EXPIRED", "Authorized scope has expired; renew it before probing")
    if port not in ALLOWED_PORTS:
        raise _deny("PROBE_PORT_NOT_ALLOWED", f"Port {port} is not an allowlisted mail/TLS port")
    host = (hostname or "").strip()
    is_ip = True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        is_ip = False
    if not is_ip and not _HOSTNAME.match(host):
        raise _deny("PROBE_TARGET_INVALID", "Target must be a bare hostname or IP address")

    scope_nets, scope_names = _split_rules(scope_targets)
    global_nets, global_names = _split_rules(global_scope.split(","))
    host_l = host.lower().rstrip(".")

    def name_allowed(names: list[str]) -> str | None:
        for n in names:
            if host_l == n or host_l.endswith("." + n):
                return n
        return None

    scope_name = None if is_ip else name_allowed(scope_names)
    global_name = None if is_ip else name_allowed(global_names)

    try:
        ips = [host] if is_ip else resolver(host, port)
    except (OSError, UnicodeError) as exc:
        raise AppError(status_code=422, code="PROBE_DNS_FAILED", message=f"Could not resolve {host}") from exc
    if not ips:
        raise AppError(status_code=422, code="PROBE_DNS_FAILED", message=f"No addresses for {host}")

    matched = ""
    for raw_ip in ips:
        ip = ipaddress.ip_address(raw_ip)
        if any(ip in net for net in NEVER_PROBE) or ip.is_multicast or ip.is_unspecified:
            raise _deny("PROBE_TARGET_FORBIDDEN", f"{host} resolves to a never-probe address ({ip})")
        in_scope_net = next((str(n) for n in scope_nets if ip.version == n.version and ip in n), None)
        in_global_net = next((str(n) for n in global_nets if ip.version == n.version and ip in n), None)
        # Name rules only ever widen to private/loopback space; public IPs need an explicit CIDR.
        private_ok = ip.is_private or ip.is_loopback
        scope_ok = in_scope_net is not None or (scope_name is not None and private_ok)
        global_ok = in_global_net is not None or (global_name is not None and private_ok)
        if ip.is_loopback and in_scope_net is None:
            scope_ok = False  # loopback only when the scope lists it explicitly
        if not (scope_ok and global_ok):
            raise _deny(
                "PROBE_OUT_OF_SCOPE",
                f"{host} resolves to {ip}, outside the authorized scope; nothing was probed",
            )
        matched = matched or (in_scope_net or f"name:{scope_name}")
    protocol, mode = ALLOWED_PORTS[port]
    return AuthorizedTarget(
        hostname=host_l,
        port=port,
        pinned_ip=str(ips[0]),
        resolved_ips=tuple(str(i) for i in ips),
        matched_rule=matched,
        protocol=protocol,
        tls_mode=mode,
    )


# ------------------------------------------------------------------- probe ----------------
def default_connector(ip: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((ip, port), timeout=timeout)


class _LineReader:
    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self.sock = sock
        self.deadline = deadline
        self.buf = b""
        self.total = 0

    def read_until(self, done: Callable[[str], bool]) -> list[str]:
        lines: list[str] = []
        while True:
            while b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                text = line.decode("ascii", errors="replace").rstrip("\r")
                lines.append(text)
                if done(text):
                    return lines
            if time.monotonic() > self.deadline or self.total > MAX_READ:
                raise TimeoutError("probe read budget exhausted")
            self.sock.settimeout(max(0.1, min(IO_TIMEOUT_S, self.deadline - time.monotonic())))
            chunk = self.sock.recv(1024)
            if not chunk:
                raise ConnectionError("server closed the connection")
            self.total += len(chunk)
            self.buf += chunk


def _starttls(sock: socket.socket, target: AuthorizedTarget, obs: ProbeObservation, deadline: float) -> bool:
    reader = _LineReader(sock, deadline)
    if target.protocol == "smtp":
        banner = reader.read_until(lambda line: line[:4] == "220 " or line[:3] in {"421", "554"})
        obs.banner_seen = bool(banner) and banner[-1].startswith("220")
        sock.sendall(b"EHLO cipheriq-probe.lab\r\n")
        caps = reader.read_until(lambda line: len(line) >= 4 and line[3] == " ")
        obs.starttls_advertised = any(line[4:].strip().upper() == "STARTTLS" for line in caps)
        if not obs.starttls_advertised:
            return False
        sock.sendall(b"STARTTLS\r\n")
        reply = reader.read_until(lambda line: len(line) >= 4 and line[3] == " ")
        obs.starttls_accepted = reply[-1].startswith("220")
    elif target.protocol == "imap":
        banner = reader.read_until(lambda line: line.startswith("* "))
        obs.banner_seen = bool(banner) and banner[-1].upper().startswith("* OK")
        sock.sendall(b"p1 CAPABILITY\r\n")
        caps = reader.read_until(lambda line: line.upper().startswith("P1 "))
        obs.starttls_advertised = any("STARTTLS" in line.upper().split() for line in caps)
        if not obs.starttls_advertised:
            return False
        sock.sendall(b"p2 STARTTLS\r\n")
        reply = reader.read_until(lambda line: line.upper().startswith("P2 "))
        obs.starttls_accepted = reply[-1].upper().startswith("P2 OK")
    else:  # pop3
        banner = reader.read_until(lambda line: line.startswith(("+OK", "-ERR")))
        obs.banner_seen = bool(banner) and banner[-1].startswith("+OK")
        sock.sendall(b"CAPA\r\n")
        caps = reader.read_until(lambda line: line.strip() == "." or line.startswith("-ERR"))
        obs.starttls_advertised = any(line.strip().upper() == "STLS" for line in caps)
        if not obs.starttls_advertised:
            return False
        sock.sendall(b"STLS\r\n")
        reply = reader.read_until(lambda line: line.startswith(("+OK", "-ERR")))
        obs.starttls_accepted = reply[-1].startswith("+OK")
    if reader.buf:
        obs.errors.append("server sent data before the TLS handshake (possible injection); aborted")
        return False
    return bool(obs.starttls_accepted)


def _client_context(profile: str, obs: ProbeObservation) -> ssl.SSLContext | None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Collection handshake: the certificate is evaluated separately (below), so verification
    # failures are recorded as findings instead of hiding every other field.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if profile == "deprecated_acceptance":
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.maximum_version = ssl.TLSVersion.TLSv1_1
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            obs.unknown_fields.append("deprecated_acceptance: probe runtime cannot offer TLS 1.0/1.1")
            return None
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        set_groups = getattr(ctx, "set_groups", None)
        if callable(set_groups):
            try:
                set_groups("X25519MLKEM768:X25519:secp256r1")
            except (ValueError, ssl.SSLError):
                obs.unknown_fields.append("probe runtime cannot offer X25519MLKEM768")
        else:
            obs.unknown_fields.append("probe runtime cannot offer X25519MLKEM768")
    return ctx


def _inspect_certificate(der: bytes | None, hostname: str, trust_pem: bytes | None, now: datetime) -> dict[str, Any]:
    if not der:
        return {"status": "unknown", "errors": [], "reason": "no certificate presented"}
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID, NameOID

    cert = x509.load_der_x509_certificate(der)
    errors: list[str] = []

    def cn(name: x509.Name) -> str | None:
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return str(attrs[0].value) if attrs else None

    subject_cn, issuer_cn = cn(cert.subject), cn(cert.issuer)
    try:
        sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        names = [n.lower() for n in sans.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        names = [subject_cn.lower()] if subject_cn else []

    def matches(pattern: str) -> bool:
        if pattern.startswith("*."):
            return hostname.count(".") == pattern.count(".") and hostname.endswith(pattern[1:])
        return hostname == pattern

    if not any(matches(n) for n in names):
        errors.append("hostname_mismatch")
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    if now < not_before:
        errors.append("not_yet_valid")
    if now > not_after:
        errors.append("expired")
    self_signed = cert.issuer == cert.subject
    trust = "no_trust_anchor_configured"
    if trust_pem:
        anchors = x509.load_pem_x509_certificates(trust_pem)
        trust = "untrusted_issuer"
        for anchor in anchors:
            if anchor.subject == cert.issuer:
                try:
                    cert.verify_directly_issued_by(anchor)
                    trust = "trusted"
                except Exception:  # noqa: BLE001 - any verification failure means untrusted
                    trust = "bad_signature"
                break
        if trust != "trusted":
            errors.append(trust)
    elif self_signed:
        errors.append("self_signed")
    status = "invalid" if errors else ("verified" if trust == "trusted" else "unverified")
    return {
        "status": status,
        "errors": errors,
        "trust": trust,
        "subject_cn": subject_cn,
        "issuer_cn": issuer_cn,
        "san_dns": names[:20],
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "public_key_type": type(cert.public_key()).__name__.replace("_", ""),
        "signature_algorithm": getattr(cert.signature_algorithm_oid, "_name", None),
    }


def run_probe(
    target: AuthorizedTarget,
    *,
    profile: str = "smtp_tls_audit",
    connector: Connector = default_connector,
    trust_pem: bytes | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> ProbeObservation:
    if profile not in PROFILES:
        raise AppError(status_code=422, code="PROBE_PROFILE_UNKNOWN", message=f"Unknown probe profile {profile}")
    start = time.monotonic()
    deadline = start + TOTAL_BUDGET_S
    obs = ProbeObservation(target=target, profile=profile, started_at=now().isoformat())
    sock: socket.socket | None = None
    try:
        ctx = _client_context(profile, obs)
        sock = connector(target.pinned_ip, target.port, CONNECT_TIMEOUT_S)
        if target.tls_mode == "starttls" and not _starttls(sock, target, obs, deadline):
            obs.status = "completed"
            if obs.starttls_advertised is False:
                obs.errors.append("STARTTLS not advertised")
            return obs
        if ctx is None:
            obs.status = "completed"
            return obs
        sock.settimeout(max(0.1, deadline - time.monotonic()))
        with ctx.wrap_socket(sock, server_hostname=target.hostname) as tls:
            sock = None  # owned by the TLS socket now
            obs.tls_version = tls.version()
            cipher = tls.cipher()
            obs.cipher_suite = cipher[0] if cipher else None
            group_fn = getattr(tls, "group", None)
            obs.negotiated_group = group_fn() if callable(group_fn) else None
            if obs.negotiated_group is None:
                obs.unknown_fields.append("negotiated_group (not exposed by this TLS runtime)")
            obs.certificate = _inspect_certificate(tls.getpeercert(binary_form=True), target.hostname, trust_pem, now())
        obs.status = "completed"
    except ssl.SSLError as exc:
        obs.status = "completed" if profile == "deprecated_acceptance" else "failed"
        obs.errors.append(f"tls_handshake_failed: {exc.reason or type(exc).__name__}")
    except (OSError, TimeoutError, ConnectionError) as exc:
        obs.status = "failed"
        obs.errors.append(f"connection: {type(exc).__name__}")
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        obs.completed_at = now().isoformat()
        obs.duration_ms = (time.monotonic() - start) * 1000.0
    return obs
