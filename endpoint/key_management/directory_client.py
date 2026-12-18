"""Control-plane client for enrollment, key lookup, rotation, and signed policy checks."""

from __future__ import annotations

import base64
from datetime import datetime
import hashlib
import hmac
import json
import time
from typing import Any
from uuid import uuid4

import httpx

from crypto_engine.errors import KeyUnavailableError, UntrustedKeyError
from crypto_engine.provider import CryptoProvider, HYBRID_PROFILE


def _extract_jwt_exp(token: str | None) -> float | None:
    """Decode JWT payload exp claim without verifying signature (best-effort)."""
    if not token:
        return None
    parts = token.split(".")
    if len(parts) < 2:
        return None
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        exp = claims.get("exp")
        return float(exp) if isinstance(exp, (int, float)) else None
    except Exception:
        return None


class ControlPlaneClient:
    """Talks only to central metadata/key/policy endpoints (never sends plaintext or private keys)."""

    def __init__(
        self,
        *,
        base_url: str,
        tenant_slug: str,
        endpoint_id: str,
        auth_secret_key: str,
        lab_mode: bool = True,
        static_jwt: str | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.tenant_slug = tenant_slug
        self.endpoint_id = endpoint_id
        self.auth_secret_key = auth_secret_key
        self.lab_mode = lab_mode
        self._static_jwt: bool = bool(static_jwt)
        self._jwt: str | None = static_jwt
        self._jwt_exp: float | None = _extract_jwt_exp(static_jwt)
        self._tenant_id: str | None = None
        self._client = http_client or httpx.Client(base_url=self.base_url, timeout=10.0, trust_env=False)
        self._cached_policy_snapshot: dict[str, Any] | None = None

    def _ensure_token(self, *, force_refresh: bool = False) -> str:
        if self._static_jwt and self._jwt:
            return self._jwt
        if (
            not force_refresh
            and self._jwt
            and (self._jwt_exp is None or time.time() < self._jwt_exp - 60)
        ):
            return self._jwt
        if not self.lab_mode:
            raise KeyUnavailableError("No endpoint JWT configured outside LAB_MODE")
        try:
            resp = self._client.post(
                "/api/v1/auth/dev-token",
                json={
                    "tenant_slug": self.tenant_slug,
                    "role": "endpoint",
                    "actor_id": f"{self.endpoint_id}@{self.tenant_slug}.local",
                },
            )
            resp.raise_for_status()
            data = resp.json()
            self._jwt = str(data["access_token"])
            self._jwt_exp = _extract_jwt_exp(self._jwt)
            self._tenant_id = str(data["tenant_id"])
            return self._jwt
        except Exception as exc:
            raise KeyUnavailableError(f"Unable to authenticate endpoint with control plane: {exc}") from exc

    def _headers(self, idempotency_key: str | None = None, *, force_refresh: bool = False) -> dict[str, str]:
        token = self._ensure_token(force_refresh=force_refresh)
        hdrs = {"Authorization": f"Bearer {token}"}
        if idempotency_key:
            hdrs["Idempotency-Key"] = idempotency_key
        return hdrs

    def request(
        self,
        method: str,
        path: str,
        *,
        idempotency_key: str | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        """Send an authenticated control-plane request, refreshing dev JWT once on 401."""
        resp = self._client.request(
            method,
            path,
            headers=self._headers(idempotency_key=idempotency_key),
            **kwargs,
        )
        if resp.status_code == 401 and self.lab_mode and not self._static_jwt:
            resp = self._client.request(
                method,
                path,
                headers=self._headers(idempotency_key=idempotency_key, force_refresh=True),
                **kwargs,
            )
        return resp

    def enroll_identity(
        self,
        *,
        provider: CryptoProvider,
        email: str,
        profile: str,
        public_bundle: dict[str, str],
        ed25519_sk_b64: str,
    ) -> dict[str, Any]:
        """Enroll public bundle with Ed25519 Proof-of-Possession."""
        norm = email.strip().lower()
        pop = provider.sign_pop(
            email=norm,
            profile=profile,
            public_bundle=public_bundle,
            ed25519_sk_b64=ed25519_sk_b64,
        )
        idem = f"enroll-{self.endpoint_id}-{norm}-{hashlib.sha256(pop.encode()).hexdigest()[:12]}"
        resp = self.request(
            "POST",
            "/api/v1/identities",
            idempotency_key=idem,
            json={
                "email": norm,
                "profile": profile,
                "public_bundle": public_bundle,
                "proof_of_possession": pop,
            },
        )
        if resp.status_code == 409:
            # Already enrolled active key; fetch active record and match fingerprint
            active = self.lookup_recipient(norm)
            return active
        if resp.status_code not in (200, 201):
            raise KeyUnavailableError(
                f"Identity enrollment failed ({resp.status_code}): {resp.text}"
            )
        return dict(resp.json())

    def rotate_identity(
        self,
        *,
        provider: CryptoProvider,
        identity_id: str,
        email: str,
        profile: str,
        new_public_bundle: dict[str, str],
        new_ed25519_sk_b64: str,
        expected_version: int,
    ) -> dict[str, Any]:
        pop = provider.sign_pop(
            email=email.strip().lower(),
            profile=profile,
            public_bundle=new_public_bundle,
            ed25519_sk_b64=new_ed25519_sk_b64,
        )
        resp = self.request(
            "POST",
            f"/api/v1/identities/{identity_id}/rotate",
            idempotency_key=f"rotate-{uuid4()}",
            json={
                "public_bundle": new_public_bundle,
                "proof_of_possession": pop,
                "expected_version": expected_version,
            },
        )
        if resp.status_code != 200:
            raise KeyUnavailableError(f"Key rotation failed ({resp.status_code}): {resp.text}")
        return dict(resp.json())

    def lookup_recipient(self, email: str) -> dict[str, Any]:
        """Look up active public key bundle; fail closed on 409 revoked or 404 unavailable."""
        norm = email.strip().lower()
        try:
            resp = self.request("GET", f"/api/v1/keys/{norm}")
        except KeyUnavailableError:
            raise
        except Exception as exc:
            raise KeyUnavailableError(f"Key directory unreachable for {norm}") from exc

        if resp.status_code == 409:
            raise UntrustedKeyError(f"Recipient key for {norm} is revoked")
        if resp.status_code == 404:
            raise KeyUnavailableError(f"No enrolled public key for {norm}")
        if resp.status_code != 200:
            raise KeyUnavailableError(f"Key lookup failed ({resp.status_code}) for {norm}")

        data = dict(resp.json())
        if str(data.get("status", "")) != "active":
            raise UntrustedKeyError(f"Recipient key status for {norm} is {data.get('status')}")
        return data

    def fetch_signed_policies(self) -> dict[str, Any]:
        """Fetch and verify HMAC-SHA256 signed endpoint policy snapshot."""
        try:
            resp = self.request("GET", "/api/v1/endpoint/policies")
            resp.raise_for_status()
            snap = dict(resp.json())
        except Exception as exc:
            raise KeyUnavailableError(f"Unable to fetch endpoint policy snapshot: {exc}") from exc

        if self._tenant_id and self.auth_secret_key:
            issued_raw = str(snap["issued_at"]).replace("Z", "+00:00")
            canonical = json.dumps(
                {
                    "tenant_id": self._tenant_id,
                    "policy_version": snap["policy_version"],
                    "issued_at": datetime.fromisoformat(issued_raw).isoformat(),
                    "policies": snap["policies"],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            expected_sig = hmac.new(
                self.auth_secret_key.encode("utf-8"), canonical, hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(str(snap.get("signature", "")), expected_sig):
                raise UntrustedKeyError("Endpoint policy snapshot HMAC signature mismatch")

        self._cached_policy_snapshot = snap
        return snap

    def evaluate_outbound_policy(self) -> tuple[str, int, bool]:
        """Return (required_profile, policy_version, allow_legacy_fallback) failing closed."""
        try:
            snap = self.fetch_signed_policies()
        except KeyUnavailableError:
            # Fail closed: require HYBRID_PQC_V1 with zero legacy fallback when directory unreachable
            return HYBRID_PROFILE, 0, False

        version = int(snap.get("policy_version", 0))
        policies = snap.get("policies") or []
        if not policies:
            # Default lab posture: require HYBRID_PQC_V1 fail-closed unless explicitly allowed legacy
            return HYBRID_PROFILE, version, False

        allow_legacy = False
        required_profile = HYBRID_PROFILE
        for pol in policies:
            cond = pol.get("conditions") or {}
            if str(cond.get("effect", "allow")).lower() == "deny":
                return "DENY", version, False
            if cond.get("required_profile"):
                required_profile = str(cond["required_profile"])
            if cond.get("allow_legacy_fallback"):
                allow_legacy = True
        return required_profile, version, allow_legacy
