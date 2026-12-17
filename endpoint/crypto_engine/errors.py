"""Typed exceptions for the endpoint hybrid PQC crypto engine (M05)."""


class CryptoEngineError(Exception):
    """Base typed error raised by crypto_engine (never leaks secret material)."""

    code: str = "CRYPTO_ERROR"

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code
        self.message = message


class UntrustedKeyError(CryptoEngineError):
    code = "UNTRUSTED_KEY"


class UnsupportedProfileError(CryptoEngineError):
    code = "UNSUPPORTED_PROFILE"


class AuthFailedError(CryptoEngineError):
    code = "AUTH_FAILED"


class ReplayError(CryptoEngineError):
    code = "REPLAY"


class KeyUnavailableError(CryptoEngineError):
    code = "KEY_UNAVAILABLE"


class InvalidEnvelopeError(CryptoEngineError):
    code = "INVALID_ENVELOPE"
