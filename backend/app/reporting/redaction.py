"""Strict redaction helpers ensuring zero secrets, mail bodies, or CoT leak into reports or audit logs."""

import re
from typing import Any

REDACTED_PLACEHOLDER = "[REDACTED]"

_SENSITIVE_SUBSTRINGS = (
    "private_key",
    "private_pem",
    "key_material",
    "passphrase",
    "password",
    "secret",
    "authorization",
    "cookie",
    "credential",
    "chain_of_thought",
    "mail_body",
    "raw_body",
    "email_body",
    "message_body",
    "raw_payload",
    "decrypted_body",
    "plaintext_body",
    "plaintext_payload",
)

_SENSITIVE_EXACT_KEYS = frozenset(
    {
        "body",
        "plaintext",
        "ciphertext",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "pem",
        "private",
        "thought",
        "thoughts",
        "reasoning",
    }
)

_TOKEN_KEY_RE = re.compile(r"(?:^|[_-])token(?:$|[_-])")
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)
_BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)


def _is_sensitive_key(key: str) -> bool:
    norm = key.strip().lower().replace("-", "_")
    if norm in _SENSITIVE_EXACT_KEYS:
        return True
    if any(part in norm for part in _SENSITIVE_SUBSTRINGS):
        return True
    if _TOKEN_KEY_RE.search(norm):
        return True
    if norm.endswith(("_body", "_pem", "_secret", "_password", "_ciphertext")):
        return True
    return False


def redact_value(value: Any, *, max_str_len: int = 2000, _depth: int = 0) -> Any:
    """Recursively scrub sensitive keys, PEM material, and bearer tokens."""
    if _depth > 16:
        return "[TRUNCATED_DEPTH]"

    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                # Preserve explicit booleans such as plaintext_mail_observed if ever passed,
                # while redacting any string/bytes/dict/list payload under sensitive keys.
                if isinstance(v, bool) and key_str.lower() in {"plaintext_mail_observed"}:
                    sanitized[key_str] = v
                else:
                    sanitized[key_str] = REDACTED_PLACEHOLDER
            else:
                sanitized[key_str] = redact_value(v, max_str_len=max_str_len, _depth=_depth + 1)
        return sanitized

    if isinstance(value, (list, tuple)):
        return [redact_value(item, max_str_len=max_str_len, _depth=_depth + 1) for item in value]

    if isinstance(value, bytes):
        return f"<bytes:{len(value)}>"

    if isinstance(value, str):
        if _PEM_RE.search(value):
            return REDACTED_PLACEHOLDER
        cleaned = _BEARER_RE.sub("Bearer [REDACTED]", value)
        if len(cleaned) > max_str_len:
            return cleaned[:max_str_len] + "...[TRUNCATED]"
        return cleaned

    return value


def redact_dict(data: dict[str, Any] | None, *, max_str_len: int = 2000) -> dict[str, Any]:
    """Return a sanitized shallow-to-deep copy of a mapping."""
    if not data:
        return {}
    result = redact_value(dict(data), max_str_len=max_str_len)
    return result if isinstance(result, dict) else {}
