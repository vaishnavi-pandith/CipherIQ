"""Deterministic synthetic mail-traffic range for M04 training and evaluation.

Each *run* is one capture: a topology (network + server crypto profile), a 10-minute
window of SMTP submission / MX relay / IMAP / IMAPS sessions and, outside the training
split, injected behavioural anomaly families. Runs are written as real PCAP bytes with
the cyber-range frame/TLS builders, then parsed by the production parser, so the model
is trained on exactly what the API will later see.

Everything is driven by ``random.Random(seed)``: the same seed gives byte-identical
captures (their SHA-256 values are recorded in the dataset manifest).

Synthetic-data limitation: timings, sizes and attack families are modelled, not
measured on a production mail estate. Metrics on this range show the method works and
is not leaking labels; they are not a claim about real-world detection rates.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import importlib.util
import math
from pathlib import Path
import random
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
_FIXTURES = REPO_ROOT / "cyber-range" / "scenarios" / "generate_fixtures.py"
_spec = importlib.util.spec_from_file_location("cipheriq_range_fixtures", _FIXTURES)
assert _spec is not None and _spec.loader is not None
fx: Any = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fx)

GENERATOR_VERSION = "ml-range/1.0.0"
BASE_TS_MS = 1_765_960_000_000
WINDOW_MS = 600_000
MSS = 1448

HYBRID = 0x11EC
X25519 = 0x001D
P256 = 0x0017
TLS13_SUITES = [0x1301, 0x1302, 0x1303]
TLS12_SUITES = [0xC02F, 0xC030, 0xCCA8]
LEGACY_SUITES = [0x000A, 0x002F, 0x0005]


@dataclass(frozen=True)
class Topology:
    name: str
    rtt_median_ms: float
    rtt_sigma: float
    retrans_p: float
    tls: str  # "1.3-hybrid" | "1.3-classical" | "1.2"
    modern_client_share: float
    plaintext_relay: bool = False
    description: str = ""


TOPOLOGIES: dict[str, Topology] = {
    "lan-hybrid": Topology("lan-hybrid", 0.8, 0.4, 0.002, "1.3-hybrid", 0.8,
                           description="On-prem MTA/IMAP with X25519MLKEM768 enabled; 20% legacy clients"),
    "lan-classical": Topology("lan-classical", 0.8, 0.4, 0.002, "1.3-classical", 0.6,
                              description="On-prem TLS 1.3 servers, X25519 only"),
    "wan-branch": Topology("wan-branch", 28.0, 0.3, 0.015, "1.3-hybrid", 0.7,
                           description="Branch office over WAN; higher RTT, jitter and retransmissions"),
    "legacy-tls12": Topology("legacy-tls12", 1.2, 0.5, 0.004, "1.2", 0.5, plaintext_relay=True,
                             description="TLS 1.2 ECDHE estate with a policy-accepted plaintext internal relay"),
    "wan-congested": Topology("wan-congested", 60.0, 0.45, 0.045, "1.3-hybrid", 0.7,
                              description="HELD OUT: congested WAN never seen in training or validation"),
}

FAMILIES = (
    "mitm_tls_relay",
    "starttls_strip",
    "downgrade_probe_burst",
    "hndl_bulk_harvest",
    "pqc_downgrade",
)
FAMILY_DESCRIPTIONS = {
    "mitm_tls_relay": "Interception relay: TCP terminates locally, TLS waits on an upstream handshake",
    "starttls_strip": "STARTTLS removed from the EHLO reply; mail continues in plaintext to a TLS server",
    "downgrade_probe_burst": "Burst of legacy-only ClientHellos (TLS 1.0/static RSA) ending in alert + RST",
    "hndl_bulk_harvest": "Harvest-now-decrypt-later style bulk mailbox pulls over classical TLS",
    "pqc_downgrade": "Client offered X25519MLKEM768 to a hybrid-capable server but settled on X25519",
}


@dataclass
class RunSpec:
    run_id: str
    split: str
    topology: str
    seed: int
    families: tuple[str, ...] = ()


@dataclass
class GeneratedRun:
    spec: RunSpec
    pcap: bytes
    labels: dict[str, str]  # stream_id -> "benign" | family
    sessions: int = 0
    notes: dict[str, Any] = field(default_factory=dict)


def _lognormal(rng: random.Random, median: float, sigma: float) -> float:
    return median * math.exp(rng.gauss(0.0, sigma))


class _Conversation:
    """One TCP stream as seen by a sensor next to the client."""

    def __init__(self, rng: random.Random, *, t0_ms: float, client: tuple[str, int],
                 server: tuple[str, int], rtt_ms: float, retrans_p: float) -> None:
        self.rng = rng
        self.t = t0_ms
        self.client = client
        self.server = server
        self.rtt = rtt_ms
        self.retrans_p = retrans_p
        self.c_seq = rng.randrange(1, 2**31)
        self.s_seq = rng.randrange(1, 2**31)
        self.frames: list[tuple[float, bytes]] = []
        self.ip_id = rng.randrange(1, 60000)

    def _frame(self, c2s: bool, flags: int, payload: bytes, seq: int, ack: int) -> bytes:
        src, dst = (self.client, self.server) if c2s else (self.server, self.client)
        self.ip_id = (self.ip_id + 1) & 0xFFFF
        return fx._eth_ipv4_tcp_frame(
            src_ip=src[0], dst_ip=dst[0], src_port=src[1], dst_port=dst[1],
            seq=seq, ack=ack, flags=flags, payload=payload, ip_id=self.ip_id,
        )

    def _emit(self, c2s: bool, flags: int, payload: bytes = b"") -> None:
        seq = self.c_seq if c2s else self.s_seq
        ack = self.s_seq if c2s else self.c_seq
        self.frames.append((self.t, self._frame(c2s, flags, payload, seq, ack)))
        if payload and self.rng.random() < self.retrans_p:
            rto = max(3 * self.rtt, 200.0) * (1 + self.rng.random())
            self.frames.append((self.t + rto, self._frame(c2s, flags, payload, seq, ack)))
        advance = len(payload) if payload else (1 if flags & 0x03 else 0)
        if c2s:
            self.c_seq = (self.c_seq + advance) % 2**32
        else:
            self.s_seq = (self.s_seq + advance) % 2**32

    def _jitter(self) -> float:
        return abs(self.rng.gauss(0.0, 0.05 * self.rtt + 0.02))

    def open(self) -> None:
        self._emit(True, 0x02)
        self.t += self.rtt + self._jitter()
        self._emit(False, 0x12)
        self.t += 0.05 + self._jitter()
        self._emit(True, 0x10)

    def _send(self, c2s: bool, data: bytes, gap_ms: float) -> None:
        self.t += gap_ms
        for i in range(0, len(data), MSS):
            self._emit(c2s, 0x18, data[i:i + MSS])
            self.t += 0.012 + self._jitter() * 0.1

    def client_says(self, data: bytes, think_ms: float = 0.5) -> None:
        self._send(True, data, think_ms + self._jitter())

    def server_says(self, data: bytes, think_ms: float = 1.0, extra_ms: float = 0.0) -> None:
        self._send(False, data, self.rtt + think_ms + extra_ms + self._jitter())

    def close(self, *, rst_by: str | None = None) -> None:
        self.t += 0.5 + self._jitter()
        if rst_by == "server":
            self._emit(False, 0x14)
            return
        if rst_by == "client":
            self._emit(True, 0x14)
            return
        self._emit(True, 0x11)
        self.t += self.rtt
        self._emit(False, 0x11)


def _app_records(rng: random.Random, total: int) -> bytes:
    out = []
    remaining = max(total, 1)
    while remaining > 0:
        n = min(remaining, 16384)
        out.append(fx._tls_record(23, 0x0303, rng.randbytes(n)))
        remaining -= n
    return b"".join(out)


@dataclass
class _Server:
    role: str  # submission | mx | imap | imaps | relay
    ip: str
    port: int
    host: str


def _servers(topology: Topology, octet: int) -> list[_Server]:
    base = f"172.28.{octet}"
    servers = [
        _Server("submission", f"{base}.20", 587, "smtp.lab.test"),
        _Server("mx", f"{base}.21", 25, "mx.lab.test"),
        _Server("imap", f"{base}.22", 143, "imap.lab.test"),
        _Server("imaps", f"{base}.22", 993, "imap.lab.test"),
    ]
    if topology.plaintext_relay:
        servers.append(_Server("relay", f"{base}.30", 25, "relay.lab.test"))
    return servers


class RunBuilder:
    def __init__(self, spec: RunSpec, octet: int) -> None:
        self.spec = spec
        self.topo = TOPOLOGIES[spec.topology]
        self.rng = random.Random(spec.seed)
        self.servers = _servers(self.topo, octet)
        self.client_pool = [f"172.28.{octet}.{100 + i}" for i in range(24)]
        self.next_port = 40000 + self.rng.randrange(0, 2000)
        self.frames: list[tuple[float, bytes]] = []
        self.labels: dict[str, str] = {}

    # ---- helpers -------------------------------------------------------------------------
    def _rtt(self) -> float:
        return max(0.08, _lognormal(self.rng, self.topo.rtt_median_ms, self.topo.rtt_sigma))

    def _conv(self, server: _Server, t0: float, label: str, client_ip: str | None = None) -> _Conversation:
        client_ip = client_ip or self.rng.choice(self.client_pool)
        self.next_port += 1 + self.rng.randrange(0, 3)
        conv = _Conversation(self.rng, t0_ms=t0, client=(client_ip, self.next_port),
                             server=(server.ip, server.port), rtt_ms=self._rtt(),
                             retrans_p=self.topo.retrans_p)
        a, b = (client_ip, self.next_port), (server.ip, server.port)
        lo, hi = (a, b) if a <= b else (b, a)
        self.labels[f"{lo[0]}:{lo[1]}-{hi[0]}:{hi[1]}"] = label
        return conv

    def _finish(self, conv: _Conversation) -> None:
        self.frames.extend(conv.frames)

    def _client_groups(self, modern: bool) -> tuple[list[int], int]:
        if self.topo.tls == "1.2":
            return [X25519, P256], X25519
        return ([HYBRID, X25519, P256], HYBRID) if modern else ([X25519, P256], X25519)

    def _server_group(self, offered: list[int], *, force_classical: bool = False) -> int:
        if self.topo.tls == "1.3-hybrid" and HYBRID in offered and not force_classical:
            return HYBRID
        return X25519 if X25519 in offered else offered[0]

    def _tls_handshake(self, conv: _Conversation, server: _Server, *, modern: bool,
                       upstream_ms: float = 0.0, force_classical: bool = False) -> None:
        offered, ks = self._client_groups(modern)
        if self.topo.tls == "1.2":
            ch = fx._build_client_hello(legacy_version=0x0303, cipher_suites=TLS12_SUITES + [0x002F],
                                        supported_versions=[], supported_groups=offered,
                                        key_share_group=None, sni_host=server.host)
            conv.client_says(ch)
            cs = self.rng.choice(TLS12_SUITES[:2])
            sh = fx._build_server_hello(legacy_version=0x0303, cipher_suite=cs)
            cert = fx._build_tls_certificate_record(fx._build_synthetic_x509_der(
                cn=server.host, issuer_cn="CipherIQ Lab Issuing CA",
                not_before_utc="251201000000Z", not_after_utc="271201000000Z"))
            conv.server_says(sh + cert + _app_records(self.rng, self.rng.randint(300, 700)),
                             think_ms=self.rng.uniform(1.0, 3.0), extra_ms=upstream_ms)
            conv.client_says(_app_records(self.rng, self.rng.randint(120, 200)))
            conv.server_says(_app_records(self.rng, 60), think_ms=0.4)
            return
        ch = fx._build_client_hello(legacy_version=0x0303, cipher_suites=TLS13_SUITES,
                                    supported_versions=[0x0304, 0x0303], supported_groups=offered,
                                    key_share_group=ks, sni_host=server.host)
        conv.client_says(ch)
        group = self._server_group(offered, force_classical=force_classical)
        extra = upstream_ms
        if force_classical and ks != group:
            extra += conv.rtt  # HelloRetryRequest round trip forced by the stripped key share
        sh = fx._build_server_hello(legacy_version=0x0303, cipher_suite=self.rng.choice(TLS13_SUITES),
                                    negotiated_tls13_version=0x0304, key_share_group=group)
        compute = self.rng.uniform(0.8, 2.5) + (0.25 if group == HYBRID else 0.0)
        conv.server_says(sh + _app_records(self.rng, self.rng.randint(2500, 4500)),
                         think_ms=compute, extra_ms=extra)
        conv.client_says(_app_records(self.rng, self.rng.randint(60, 120)))

    # ---- benign sessions ------------------------------------------------------------------
    def benign_session(self, server: _Server, t0: float, label: str = "benign", *,
                       upstream_ms: float = 0.0, s2c_scale: float = 1.0,
                       force_classical: bool = False, modern: bool | None = None,
                       client_ip: str | None = None) -> None:
        conv = self._conv(server, t0, label, client_ip)
        conv.open()
        modern = self.rng.random() < self.topo.modern_client_share if modern is None else modern
        relay = upstream_ms
        if server.role in {"submission", "mx", "relay"}:
            conv.server_says(f"220 {server.host} ESMTP ready\r\n".encode(), think_ms=self.rng.uniform(1, 6))
            conv.client_says(b"EHLO client.lab.test\r\n", think_ms=self.rng.uniform(0.2, 2))
            if server.role == "relay":
                conv.server_says(f"250-{server.host}\r\n250-PIPELINING\r\n250 8BITMIME\r\n".encode(),
                                 think_ms=self.rng.uniform(0.5, 2))
                self._plaintext_mail(conv)
            else:
                conv.server_says(f"250-{server.host}\r\n250-PIPELINING\r\n250-SIZE 33554432\r\n"
                                 "250-STARTTLS\r\n250 8BITMIME\r\n".encode(), think_ms=self.rng.uniform(0.5, 2))
                conv.client_says(b"STARTTLS\r\n", think_ms=self.rng.uniform(0.2, 1))
                conv.server_says(b"220 2.0.0 Ready to start TLS\r\n", think_ms=self.rng.uniform(0.2, 1))
                self._tls_handshake(conv, server, modern=modern, upstream_ms=relay,
                                    force_classical=force_classical)
                size = int(min(_lognormal(self.rng, 12_000, 1.0), 2_000_000))
                conv.client_says(_app_records(self.rng, size), think_ms=self.rng.uniform(1, 20))
                conv.server_says(_app_records(self.rng, self.rng.randint(80, 400)),
                                 think_ms=self.rng.uniform(2, 15), extra_ms=relay)
        else:
            if server.role == "imap":
                conv.server_says(b"* OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] ready\r\n",
                                 think_ms=self.rng.uniform(1, 5))
                conv.client_says(b"a001 STARTTLS\r\n", think_ms=self.rng.uniform(0.2, 1))
                conv.server_says(b"a001 OK Begin TLS negotiation now\r\n", think_ms=self.rng.uniform(0.2, 1))
            self._tls_handshake(conv, server, modern=modern, upstream_ms=relay,
                                force_classical=force_classical)
            conv.client_says(_app_records(self.rng, self.rng.randint(150, 900)),
                             think_ms=self.rng.uniform(1, 10))
            pulled = int(min(_lognormal(self.rng, 40_000, 1.1), 3_000_000) * s2c_scale)
            chunks = max(1, min(int(pulled // 250_000) + 1, 40))
            for _ in range(chunks):
                conv.server_says(_app_records(self.rng, pulled // chunks),
                                 think_ms=self.rng.uniform(2, 20), extra_ms=relay)
                if chunks > 1:
                    conv.client_says(_app_records(self.rng, self.rng.randint(40, 120)),
                                     think_ms=self.rng.uniform(1, 30))
        conv.close(rst_by="client" if self.rng.random() < 0.01 else None)
        self._finish(conv)

    def _plaintext_mail(self, conv: _Conversation) -> None:
        conv.client_says(b"MAIL FROM:<sender@lab.test>\r\n")
        conv.server_says(b"250 2.1.0 Ok\r\n", think_ms=self.rng.uniform(0.3, 2))
        conv.client_says(b"RCPT TO:<rcpt@lab.test>\r\n")
        conv.server_says(b"250 2.1.5 Ok\r\n", think_ms=self.rng.uniform(0.3, 2))
        conv.client_says(b"DATA\r\n")
        conv.server_says(b"354 End data with <CR><LF>.<CR><LF>\r\n", think_ms=self.rng.uniform(0.3, 1))
        body = b"Subject: synthetic lab message\r\n\r\n" + (b"synthetic lab text " * self.rng.randint(80, 900))
        conv.client_says(body + b"\r\n.\r\n", think_ms=self.rng.uniform(1, 10))
        conv.server_says(b"250 2.0.0 Ok: queued\r\n", think_ms=self.rng.uniform(1, 8))
        conv.client_says(b"QUIT\r\n")
        conv.server_says(b"221 2.0.0 Bye\r\n", think_ms=0.3)

    # ---- anomaly families ----------------------------------------------------------------
    def _tls_servers(self) -> list[_Server]:
        return [s for s in self.servers if s.role != "relay"]

    def mitm_tls_relay(self) -> int:
        target = self.rng.choice(self._tls_servers())
        n = self.rng.randint(3, 6)
        for _ in range(n):
            upstream = _lognormal(self.rng, 45.0, 0.5) + self.rng.uniform(2, 6)
            self.benign_session(target, self.rng.uniform(0, WINDOW_MS - 30_000), "mitm_tls_relay",
                                upstream_ms=upstream)
        return n

    def starttls_strip(self) -> int:
        target = self.rng.choice([s for s in self.servers if s.role in {"submission", "mx"}])
        n = self.rng.randint(2, 5)
        for _ in range(n):
            conv = self._conv(target, self.rng.uniform(0, WINDOW_MS - 30_000), "starttls_strip")
            conv.open()
            conv.server_says(f"220 {target.host} ESMTP ready\r\n".encode(), think_ms=self.rng.uniform(1, 6))
            conv.client_says(b"EHLO client.lab.test\r\n", think_ms=self.rng.uniform(0.2, 2))
            # The stripper rewrites the capability list; one extra hop of latency.
            conv.server_says(f"250-{target.host}\r\n250-PIPELINING\r\n250-SIZE 33554432\r\n"
                             "250 8BITMIME\r\n".encode(), think_ms=self.rng.uniform(0.5, 2),
                             extra_ms=self.rng.uniform(0.5, 4))
            self._plaintext_mail(conv)
            conv.close()
            self._finish(conv)
        return n

    def downgrade_probe_burst(self) -> int:
        target = self.rng.choice([s for s in self.servers if s.role in {"submission", "mx"}])
        n = self.rng.randint(20, 35)
        start = self.rng.uniform(0, WINDOW_MS - 60_000)
        span = self.rng.uniform(20_000, 40_000)
        scanner = f"{self.client_pool[0].rsplit('.', 1)[0]}.{200 + self.rng.randrange(40)}"
        for i in range(n):
            conv = self._conv(target, start + span * i / n + self.rng.uniform(0, 400), "downgrade_probe_burst",
                              client_ip=scanner)
            conv.open()
            conv.server_says(f"220 {target.host} ESMTP ready\r\n".encode(), think_ms=self.rng.uniform(1, 6))
            conv.client_says(b"EHLO scanner\r\n", think_ms=0.1)
            conv.server_says(f"250-{target.host}\r\n250-STARTTLS\r\n250 8BITMIME\r\n".encode(), think_ms=1.0)
            conv.client_says(b"STARTTLS\r\n", think_ms=0.1)
            conv.server_says(b"220 2.0.0 Ready to start TLS\r\n", think_ms=0.5)
            legacy = self.rng.choice([0x0301, 0x0302])
            ch = fx._build_client_hello(legacy_version=legacy, cipher_suites=LEGACY_SUITES,
                                        supported_versions=[], supported_groups=[P256],
                                        key_share_group=None, sni_host=target.host)
            conv.client_says(ch, think_ms=0.1)
            conv.server_says(fx._tls_record(21, 0x0303, bytes([2, 40])), think_ms=0.4)
            conv.close(rst_by="server")
            self._finish(conv)
        return n

    def hndl_bulk_harvest(self) -> int:
        target = self.rng.choice([s for s in self.servers if s.role in {"imap", "imaps"}])
        n = self.rng.randint(8, 14)
        start = self.rng.uniform(0, WINDOW_MS - 120_000)
        account = self.rng.choice(self.client_pool)  # one compromised mailbox client
        for i in range(n):
            scale = _lognormal(self.rng, 30.0, 0.35)
            self.benign_session(target, start + i * self.rng.uniform(4_000, 9_000), "hndl_bulk_harvest",
                                s2c_scale=scale, modern=False, client_ip=account)
        return n

    def pqc_downgrade(self) -> int:
        target = self.rng.choice(self._tls_servers())
        n = self.rng.randint(3, 6)
        for _ in range(n):
            self.benign_session(target, self.rng.uniform(0, WINDOW_MS - 30_000), "pqc_downgrade",
                                force_classical=True, modern=True)
        return n

    # ---- run -----------------------------------------------------------------------------
    def build(self) -> GeneratedRun:
        n_benign = self.rng.randint(45, 70)
        weights = {"submission": 0.3, "mx": 0.25, "imap": 0.2, "imaps": 0.25, "relay": 0.04}
        pool = [s for s in self.servers]
        w = [weights[s.role] for s in pool]
        for _ in range(n_benign):
            server = self.rng.choices(pool, weights=w, k=1)[0]
            self.benign_session(server, self.rng.uniform(0, WINDOW_MS - 20_000))
        injected: dict[str, int] = {}
        family_fns: dict[str, Callable[[], int]] = {
            "mitm_tls_relay": self.mitm_tls_relay,
            "starttls_strip": self.starttls_strip,
            "downgrade_probe_burst": self.downgrade_probe_burst,
            "hndl_bulk_harvest": self.hndl_bulk_harvest,
            "pqc_downgrade": self.pqc_downgrade,
        }
        for fam in self.spec.families:
            injected[fam] = family_fns[fam]()
        packets = []
        for t_ms, frame in sorted(self.frames, key=lambda f: f[0]):
            ts = BASE_TS_MS + t_ms
            packets.append((int(ts // 1000), int((ts % 1000) * 1000), frame))
        return GeneratedRun(self.spec, fx._build_pcap(packets), dict(self.labels),
                            sessions=len(self.labels), notes={"benign": n_benign, "injected": injected})


def build_run(spec: RunSpec, index: int) -> GeneratedRun:
    return RunBuilder(spec, octet=10 + (index % 200)).build()


def default_run_plan(base_seed: int = 20261218) -> list[RunSpec]:
    """Group split by run: train is benign-only; test holds out two families and one topology."""
    plan: list[tuple[str, str, tuple[str, ...]]] = []
    for topo, count in (("lan-hybrid", 5), ("lan-classical", 4), ("wan-branch", 4), ("legacy-tls12", 3)):
        plan += [("train", topo, ())] * count
    seen = ("mitm_tls_relay", "starttls_strip", "downgrade_probe_burst")
    plan += [
        ("validation", "lan-hybrid", seen),
        ("validation", "lan-classical", ("mitm_tls_relay", "downgrade_probe_burst")),
        ("validation", "wan-branch", seen),
        ("validation", "legacy-tls12", ("starttls_strip", "mitm_tls_relay")),
        ("validation", "lan-hybrid", ()),
        ("validation", "lan-classical", ()),
    ]
    plan += [
        ("test", "lan-hybrid", ("mitm_tls_relay", "pqc_downgrade")),
        ("test", "lan-hybrid", ("downgrade_probe_burst", "pqc_downgrade")),
        ("test", "lan-classical", ("hndl_bulk_harvest", "starttls_strip")),
        ("test", "lan-classical", ()),
        ("test", "wan-branch", ("mitm_tls_relay", "hndl_bulk_harvest")),
        ("test", "wan-branch", ("pqc_downgrade",)),
        ("test", "legacy-tls12", ("starttls_strip", "downgrade_probe_burst")),
        ("test", "wan-congested", ("hndl_bulk_harvest", "mitm_tls_relay")),
        ("test", "wan-congested", ()),
        ("test", "lan-hybrid", ()),
    ]
    return [
        RunSpec(run_id=f"run-{i:03d}-{split}-{topo}", split=split, topology=topo,
                seed=base_seed + i * 7919, families=fams)
        for i, (split, topo, fams) in enumerate(plan)
    ]
