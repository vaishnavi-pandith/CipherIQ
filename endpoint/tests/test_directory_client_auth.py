"""Regression tests for ControlPlaneClient dev-JWT expiry and 401 auto-refresh."""

from __future__ import annotations

import base64
import json
import time

import httpx
import pytest

from crypto_engine.errors import KeyUnavailableError
from key_management.directory_client import ControlPlaneClient


def _make_jwt(exp: float) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(
        json.dumps({"sub": "ep-alice", "exp": int(exp)}).encode("utf-8")
    ).decode().rstrip("=")
    return f"{header}.{payload}.sig"


def test_proactively_refreshes_expiring_dev_token() -> None:
    stale = _make_jwt(time.time() - 10)
    fresh = _make_jwt(time.time() + 3600)
    seen_tokens: list[str] = []
    dev_token_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal dev_token_calls
        if request.url.path == "/api/v1/auth/dev-token":
            dev_token_calls += 1
            return httpx.Response(200, json={"access_token": fresh, "tenant_id": "11111111-1111-4111-8111-111111111111"})
        seen_tokens.append(request.headers.get("Authorization", ""))
        return httpx.Response(200, json={"email": "bob@cipheriq.test", "status": "active", "profile": "HYBRID_PQC_V1"})

    client = ControlPlaneClient(
        base_url="http://backend.test",
        tenant_slug="tenant-a",
        endpoint_id="endpoint-alice",
        auth_secret_key="secret",
        lab_mode=True,
        http_client=httpx.Client(base_url="http://backend.test", transport=httpx.MockTransport(handler)),
    )
    client._jwt = stale
    client._jwt_exp = time.time() - 10

    rec = client.lookup_recipient("bob@cipheriq.test")
    assert rec["status"] == "active"
    assert dev_token_calls == 1
    assert seen_tokens == [f"Bearer {fresh}"]


def test_refreshes_once_on_401_and_retries() -> None:
    first = _make_jwt(time.time() + 3600)
    second = _make_jwt(time.time() + 7200)
    tokens = iter([first, second])
    dev_token_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal dev_token_calls
        if request.url.path == "/api/v1/auth/dev-token":
            dev_token_calls += 1
            return httpx.Response(200, json={"access_token": next(tokens), "tenant_id": "11111111-1111-4111-8111-111111111111"})
        if request.headers.get("Authorization") == f"Bearer {first}":
            return httpx.Response(401, json={"error": {"code": "UNAUTHENTICATED", "message": "Expired"}})
        return httpx.Response(200, json={"email": "bob@cipheriq.test", "status": "active", "profile": "HYBRID_PQC_V1"})

    client = ControlPlaneClient(
        base_url="http://backend.test",
        tenant_slug="tenant-a",
        endpoint_id="endpoint-alice",
        auth_secret_key="secret",
        lab_mode=True,
        http_client=httpx.Client(base_url="http://backend.test", transport=httpx.MockTransport(handler)),
    )

    rec = client.lookup_recipient("bob@cipheriq.test")
    assert rec["profile"] == "HYBRID_PQC_V1"
    assert dev_token_calls == 2


def test_static_jwt_never_calls_dev_token_on_401() -> None:
    static = _make_jwt(time.time() - 10)
    dev_token_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal dev_token_calls
        if request.url.path == "/api/v1/auth/dev-token":
            dev_token_calls += 1
            return httpx.Response(200, json={})
        return httpx.Response(401, json={"error": {"code": "UNAUTHENTICATED", "message": "Expired"}})

    client = ControlPlaneClient(
        base_url="http://backend.test",
        tenant_slug="tenant-a",
        endpoint_id="endpoint-alice",
        auth_secret_key="secret",
        lab_mode=True,
        static_jwt=static,
        http_client=httpx.Client(base_url="http://backend.test", transport=httpx.MockTransport(handler)),
    )

    with pytest.raises(KeyUnavailableError):
        client.lookup_recipient("bob@cipheriq.test")
    assert dev_token_calls == 0
