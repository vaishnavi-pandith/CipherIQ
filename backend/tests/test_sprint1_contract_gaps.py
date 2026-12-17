"""Sprint 1 contract-gap additions consumed by the React console (Dev 3).

Covers: GET /identities, GET /captures, list filters + cursor pagination on
/findings, /sessions, /assets, and the frozen GraphRAG template catalogue.
"""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)

FILTERABLE_LISTS = {
    "/api/v1/findings": {"severity", "status", "category", "rule_id", "asset_id", "session_id", "capture_id"},
    "/api/v1/sessions": {"capture_id", "asset_id", "protocol", "visibility"},
    "/api/v1/assets": {"kind", "criticality"},
    "/api/v1/captures": {"status", "scope_id"},
    "/api/v1/identities": {"status", "email"},
}


def _auth(role: str = "analyst", tenant_slug: str = "tenant-a") -> dict[str, str]:
    resp = client.post("/api/v1/auth/dev-token", json={"tenant_slug": tenant_slug, "role": role})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_openapi_exposes_new_sprint1_routes() -> None:
    paths = app.openapi()["paths"]
    assert "get" in paths["/api/v1/identities"]
    assert "get" in paths["/api/v1/captures"]
    assert "get" in paths["/api/v1/graph/templates"]


def test_list_endpoints_declare_filters_and_cursor_pagination() -> None:
    paths = app.openapi()["paths"]
    for path, filters in FILTERABLE_LISTS.items():
        params = {p["name"] for p in paths[path]["get"].get("parameters", [])}
        missing = (filters | {"limit", "cursor"}) - params
        assert not missing, f"{path} missing query params: {missing}"


def test_list_endpoints_return_paginated_envelope() -> None:
    headers = _auth("analyst")
    for path in FILTERABLE_LISTS:
        resp = client.get(path, params={"limit": 10}, headers=headers)
        assert resp.status_code == 200, path
        body = resp.json()
        assert body["items"] == [] and "next_cursor" in body


def test_list_limit_is_bounded() -> None:
    resp = client.get("/api/v1/findings", params={"limit": 500}, headers=_auth())
    assert resp.status_code == 422


def test_list_endpoints_require_authentication() -> None:
    for path in FILTERABLE_LISTS:
        assert client.get(path).status_code == 401, path


def test_identities_list_allows_viewer_but_captures_list_denies_viewer() -> None:
    viewer = _auth("viewer")
    assert client.get("/api/v1/identities", headers=viewer).status_code == 200
    assert client.get("/api/v1/captures", headers=viewer).status_code == 403


def test_graph_template_catalogue_matches_enum() -> None:
    resp = client.get("/api/v1/graph/templates", headers=_auth("viewer"))
    assert resp.status_code == 200
    ids = {t["template_id"] for t in resp.json()}
    enum_ids = set(app.openapi()["components"]["schemas"]["GraphQueryRequest"]["properties"]["template_id"]["enum"])
    assert ids == enum_ids
    assert "asset_exposure_paths" in ids


def test_graph_query_rejects_unknown_template() -> None:
    resp = client.post(
        "/api/v1/graph/query",
        json={"template_id": "MATCH (n) RETURN n", "params": {}},
        headers=_auth(),
    )
    assert resp.status_code == 422


def test_graph_query_requires_template_params() -> None:
    resp = client.post(
        "/api/v1/graph/query",
        json={"template_id": "asset_exposure_paths", "params": {}},
        headers=_auth(),
    )
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "GRAPH_TEMPLATE_PARAMS_MISSING"


def test_graph_query_forbids_client_supplied_tenant() -> None:
    resp = client.post(
        "/api/v1/graph/query",
        json={
            "template_id": "asset_exposure_paths",
            "params": {"asset_id": "a", "tenant_id": "other-tenant"},
        },
        headers=_auth(),
    )
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "GRAPH_TEMPLATE_PARAM_FORBIDDEN"


def test_graph_query_accepts_valid_template() -> None:
    resp = client.post(
        "/api/v1/graph/query",
        json={"template_id": "asset_exposure_paths", "params": {"asset_id": "asset-01"}, "max_depth": 3},
        headers=_auth(),
    )
    assert resp.status_code == 200
    assert resp.json() == {"nodes": [], "edges": [], "evidence_refs": []}
