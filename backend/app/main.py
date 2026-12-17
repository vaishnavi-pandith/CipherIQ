"""FastAPI entrypoint registering all 14 Sprint 0 stub routers and health endpoints."""

from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from starlette.responses import Response

from app.api.routes import (
    agents,
    audit,
    captures,
    endpoint_api,
    findings,
    graph,
    identities,
    ml,
    policies,
    remediation,
    reports,
    risk,
    sessions,
    verification,
    ws,
)
from app.auth import routes as auth_routes
from app.core.config import get_settings
from app.core.database import get_engine
from app.core.errors import register_error_handlers
from app.schemas.common import HealthResponse


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        openapi_url=f"{settings.api_v1_prefix}/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list(),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def attach_request_id(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
        request_id = request.headers.get("X-Request-Id") or str(uuid4())
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-Id"] = request_id
        return response

    register_error_handlers(app)

    @app.get("/health/live", response_model=HealthResponse, tags=["health"])
    def health_live() -> HealthResponse:
        return HealthResponse(status="ok", version=settings.app_version)

    @app.get("/health/ready", response_model=HealthResponse, tags=["health"])
    def health_ready() -> HealthResponse:
        db_status = "unknown"
        try:
            with get_engine().connect() as conn:
                conn.execute(text("SELECT 1"))
            db_status = "ok"
        except Exception:
            db_status = "unavailable"
        overall = "ok" if db_status == "ok" else "degraded"
        return HealthResponse(
            status=overall,
            version=settings.app_version,
            details={"database": db_status},
        )

    prefix = settings.api_v1_prefix
    app.include_router(auth_routes.router, prefix=prefix)

    # All 14 domain routers frozen in Sprint 0
    app.include_router(captures.router, prefix=prefix)
    app.include_router(sessions.router, prefix=prefix)
    app.include_router(findings.router, prefix=prefix)
    app.include_router(risk.router, prefix=prefix)
    app.include_router(identities.router, prefix=prefix)
    app.include_router(policies.router, prefix=prefix)
    app.include_router(graph.router, prefix=prefix)
    app.include_router(agents.router, prefix=prefix)
    app.include_router(remediation.router, prefix=prefix)
    app.include_router(verification.router, prefix=prefix)
    app.include_router(endpoint_api.router, prefix=prefix)
    app.include_router(reports.router, prefix=prefix)
    app.include_router(audit.router, prefix=prefix)
    # Sprint 3 (Dev 1): M04 anomaly engine
    app.include_router(ml.router, prefix=prefix)
    app.include_router(ws.router)

    return app


app = create_app()
