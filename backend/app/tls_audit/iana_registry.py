"""Versioned IANA TLS version, cipher suite, and named group registry."""

from dataclasses import dataclass

REGISTRY_VERSION = "iana-tls-v1.0.0"


@dataclass(frozen=True)
class TlsVersionInfo:
    code: int
    name: str
    deprecated: bool


@dataclass(frozen=True)
class CipherSuiteInfo:
    code: int
    name: str
    aead: bool
    forward_secrecy: bool
    weak: bool
    kex_family: str  # "tls13_negotiated", "ecdhe", "dhe", "rsa_static"


@dataclass(frozen=True)
class NamedGroupInfo:
    code: int
    name: str
    quantum_safe_hybrid: bool
    classical_only: bool


TLS_VERSIONS: dict[int, TlsVersionInfo] = {
    0x0300: TlsVersionInfo(0x0300, "SSLv3", deprecated=True),
    0x0301: TlsVersionInfo(0x0301, "TLSv1.0", deprecated=True),
    0x0302: TlsVersionInfo(0x0302, "TLSv1.1", deprecated=True),
    0x0303: TlsVersionInfo(0x0303, "TLSv1.2", deprecated=False),
    0x0304: TlsVersionInfo(0x0304, "TLSv1.3", deprecated=False),
}

CIPHER_SUITES: dict[int, CipherSuiteInfo] = {
    # TLS 1.3 AEAD suites (RFC 8446)
    0x1301: CipherSuiteInfo(0x1301, "TLS_AES_128_GCM_SHA256", True, True, False, "tls13_negotiated"),
    0x1302: CipherSuiteInfo(0x1302, "TLS_AES_256_GCM_SHA384", True, True, False, "tls13_negotiated"),
    0x1303: CipherSuiteInfo(0x1303, "TLS_CHACHA20_POLY1305_SHA256", True, True, False, "tls13_negotiated"),
    0x1304: CipherSuiteInfo(0x1304, "TLS_AES_128_CCM_SHA256", True, True, False, "tls13_negotiated"),
    # Modern TLS 1.2 ECDHE AEAD suites
    0xC02B: CipherSuiteInfo(0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", True, True, False, "ecdhe"),
    0xC02C: CipherSuiteInfo(0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", True, True, False, "ecdhe"),
    0xC02F: CipherSuiteInfo(0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", True, True, False, "ecdhe"),
    0xC030: CipherSuiteInfo(0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", True, True, False, "ecdhe"),
    0xCCA8: CipherSuiteInfo(0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", True, True, False, "ecdhe"),
    0xCCA9: CipherSuiteInfo(0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", True, True, False, "ecdhe"),
    0x009E: CipherSuiteInfo(0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", True, True, False, "dhe"),
    0x009F: CipherSuiteInfo(0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", True, True, False, "dhe"),
    # Weak / Legacy / Non-FS suites
    0x0004: CipherSuiteInfo(0x0004, "TLS_RSA_WITH_RC4_128_MD5", False, False, True, "rsa_static"),
    0x0005: CipherSuiteInfo(0x0005, "TLS_RSA_WITH_RC4_128_SHA", False, False, True, "rsa_static"),
    0x000A: CipherSuiteInfo(0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", False, False, True, "rsa_static"),
    0x002F: CipherSuiteInfo(0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA", False, False, True, "rsa_static"),
    0x0035: CipherSuiteInfo(0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", False, False, True, "rsa_static"),
    0xC013: CipherSuiteInfo(0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", False, True, True, "ecdhe"),
    0xC014: CipherSuiteInfo(0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", False, True, True, "ecdhe"),
}

NAMED_GROUPS: dict[int, NamedGroupInfo] = {
    0x0017: NamedGroupInfo(0x0017, "secp256r1", quantum_safe_hybrid=False, classical_only=True),
    0x0018: NamedGroupInfo(0x0018, "secp384r1", quantum_safe_hybrid=False, classical_only=True),
    0x0019: NamedGroupInfo(0x0019, "secp521r1", quantum_safe_hybrid=False, classical_only=True),
    0x001D: NamedGroupInfo(0x001D, "x25519", quantum_safe_hybrid=False, classical_only=True),
    0x001E: NamedGroupInfo(0x001E, "x448", quantum_safe_hybrid=False, classical_only=True),
    0x0100: NamedGroupInfo(0x0100, "ffdhe2048", quantum_safe_hybrid=False, classical_only=True),
    0x0101: NamedGroupInfo(0x0101, "ffdhe3072", quantum_safe_hybrid=False, classical_only=True),
    # Hybrid PQC groups (IANA TLS Supported Groups / drafts)
    0x11EB: NamedGroupInfo(0x11EB, "SecP256r1MLKEM768", quantum_safe_hybrid=True, classical_only=False),
    0x11EC: NamedGroupInfo(0x11EC, "X25519MLKEM768", quantum_safe_hybrid=True, classical_only=False),
    0x6399: NamedGroupInfo(0x6399, "X25519Kyber768Draft00", quantum_safe_hybrid=True, classical_only=False),
}


def lookup_tls_version(code: int | None) -> TlsVersionInfo | None:
    if code is None:
        return None
    return TLS_VERSIONS.get(code) or TlsVersionInfo(code, f"0x{code:04x}", deprecated=code < 0x0303)


def lookup_cipher_suite(code: int | None) -> CipherSuiteInfo | None:
    if code is None:
        return None
    return CIPHER_SUITES.get(code)


def lookup_named_group(code: int | None) -> NamedGroupInfo | None:
    if code is None:
        return None
    return NAMED_GROUPS.get(code)
