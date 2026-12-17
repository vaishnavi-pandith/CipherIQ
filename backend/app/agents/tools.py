"""Typed, tenant-scoped agent tool gateway with redaction and budget enforcement (Dev 2)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.knowledge.retrieval import HybridGraphRAGService
from app.ml_engine.service import DefaultMLAnomalyService
from app.knowledge.store import get_graph_store
from app.models.tables import Asset, Finding, Identity, NetworkSession, SecurityPolicy
from app.policies.remediation import RemediationGateway
from app.risk_engine.scorer import DefaultRiskService

REDACTED_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "secret",
        "token",
        "private_key",
        "raw_payload",
        "mail_body",
        "authorization",
    }
)

ALLOWLISTED_TOOLS: frozenset[str] = frozenset(
    {
        "query_assets_sessions",
        "query_findings",
        "assess_risk_posture",
        "score_session_anomalies",
        "query_graph_template",
        "search_compliance_kb",
        "check_keys_and_policies",
        "propose_remediation_plan",
    }
)


def redact_value(obj: Any, depth: int = 0) -> Any:
    """Recursively redact sensitive keys and truncate oversized strings."""
    if depth > 4:
        return "<truncated>"
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in REDACTED_KEYS:
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_value(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [redact_value(x, depth + 1) for x in obj[:25]]
    if isinstance(obj, str) and len(obj) > 240:
        return obj[:240] + "...[truncated]"
    return obj


@dataclass
class ToolContext:
    """Runtime-injected authority context (never model-supplied)."""

    tenant_id: UUID
    actor_id: str
    scope_id: UUID
    run_id: UUID
    correlation_id: str
    max_tool_calls: int = 20
    tool_calls_used: int = 0
    evidence_ids: list[str] = field(default_factory=list)


class AgentToolGateway:
    """Executes only allowlisted, typed tools with strict tenant isolation and budgets."""

    def __init__(
        self,
        *,
        graph_service: HybridGraphRAGService | None = None,
        remediation_gateway: RemediationGateway | None = None,
    ) -> None:
        self._graph = graph_service
        self._remediation = remediation_gateway or RemediationGateway()

    def _get_graph(self) -> HybridGraphRAGService:
        if self._graph is None:
            self._graph = HybridGraphRAGService(get_graph_store())
        return self._graph

    def _consume_budget(self, ctx: ToolContext, tool_name: str) -> None:
        if tool_name not in ALLOWLISTED_TOOLS:
            raise AppError(
                status_code=403,
                code="TOOL_NOT_ALLOWLISTED",
                message=f"Tool '{tool_name}' is not in the agent allowlist",
            )
        if ctx.tool_calls_used >= ctx.max_tool_calls:
            raise AppError(
                status_code=429,
                code="AGENT_BUDGET_EXCEEDED",
                message=f"Agent run exceeded max tool calls ({ctx.max_tool_calls})",
            )
        ctx.tool_calls_used += 1

    def query_assets_sessions(
        self, db: Session, ctx: ToolContext, *, asset_ids: list[UUID]
    ) -> dict[str, Any]:
        self._consume_budget(ctx, "query_assets_sessions")
        assets = (
            db.query(Asset)
            .filter(Asset.tenant_id == ctx.tenant_id, Asset.id.in_(asset_ids))
            .all()
        )
        sessions = (
            db.query(NetworkSession)
            .filter(
                NetworkSession.tenant_id == ctx.tenant_id,
                NetworkSession.asset_id.in_([a.id for a in assets]) if assets else True,
            )
            .order_by(NetworkSession.observed_at.desc())
            .limit(20)
            .all()
        )
        for s in sessions:
            ctx.evidence_ids.append(f"session:{s.id}")
        return {
            "assets": [{"id": str(a.id), "hostname": a.hostname, "kind": a.kind} for a in assets],
            "sessions": [
                {
                    "id": str(s.id),
                    "protocol": s.protocol,
                    "tls_version": (s.tls_fields or {}).get("tls_version"),
                    "negotiated_group": (s.tls_fields or {}).get("negotiated_group"),
                    "visibility": s.visibility,
                }
                for s in sessions
            ],
        }

    def query_findings(
        self, db: Session, ctx: ToolContext, *, asset_ids: list[UUID]
    ) -> dict[str, Any]:
        self._consume_budget(ctx, "query_findings")
        query = db.query(Finding).filter(Finding.tenant_id == ctx.tenant_id)
        if asset_ids:
            query = query.filter(Finding.asset_id.in_(asset_ids))
        rows = query.order_by(Finding.observed_at.desc()).limit(50).all()
        for f in rows:
            for ev in f.evidence_ids or []:
                if ev not in ctx.evidence_ids:
                    ctx.evidence_ids.append(ev)
        return {
            "count": len(rows),
            "findings": [
                {
                    "id": str(f.id),
                    "asset_id": str(f.asset_id),
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "status": f.status,
                    "visibility": f.visibility,
                }
                for f in rows
            ],
        }

    def assess_risk_posture(self, db: Session, ctx: ToolContext) -> dict[str, Any]:
        self._consume_budget(ctx, "assess_risk_posture")
        risk = DefaultRiskService(db)
        posture = risk.assess_posture(tenant_id=ctx.tenant_id, scope_id=ctx.scope_id)
        readiness = risk.compute_quantum_readiness(tenant_id=ctx.tenant_id)
        return {
            "overall_status": posture.get("overall_status"),
            "coverage_ratio": posture.get("coverage_ratio"),
            "critical_overrides": posture.get("critical_overrides", []),
            "hndl_exposure_status": readiness.hndl_exposure_status,
        }

    def score_session_anomalies(
        self, db: Session, ctx: ToolContext, *, asset_ids: list[UUID]
    ) -> dict[str, Any]:
        """M04 behavioural cue (read-only). A flag asks for more evidence; it never acts."""
        self._consume_budget(ctx, "score_session_anomalies")
        try:
            version, scored = DefaultMLAnomalyService(db).score_sessions(
                tenant_id=ctx.tenant_id, asset_ids=list(asset_ids) or None, limit=200
            )
        except AppError as exc:
            return {"model_version": None, "scored": 0, "flagged_sessions": [],
                    "degraded_reason": exc.code, "next_step": "none"}
        counts: dict[str, int] = {}
        for item in scored:
            counts[item["verdict"]] = counts.get(item["verdict"], 0) + 1
        flagged = [s for s in scored if s["verdict"] in {"anomalous", "borderline"}][:5]
        for item in flagged:
            ref = f"ml:{version}:session:{item['session_id']}"
            if ref not in ctx.evidence_ids:
                ctx.evidence_ids.append(ref)
        return {
            "model_version": version,
            "scored": len(scored),
            "counts": counts,
            "flagged_sessions": [
                {
                    "session_id": item["session_id"],
                    "verdict": item["verdict"],
                    "score": item["score"],
                    "driving_view": item["driving_view"],
                    "top_signal": (item["top_deviations"][0]["label"] if item["top_deviations"] else None),
                }
                for item in flagged
            ],
            "next_step": "request_authorized_active_probe" if flagged else "none",
            "note": "Behavioural deviation from the lab baseline; not proof of attack; risk score unchanged.",
        }

    def query_graph_template(
        self, db: Session, ctx: ToolContext, *, template_id: str, params: dict[str, Any]
    ) -> dict[str, Any]:
        _ = db
        self._consume_budget(ctx, "query_graph_template")
        try:
            res = self._get_graph().run_template_query(
                tenant_id=ctx.tenant_id,
                template_id=template_id,
                params=params,
            )
            return {
                "nodes": len(res.get("nodes", [])),
                "edges": len(res.get("edges", [])),
                "evidence_refs": res.get("evidence_refs", [])[:10],
            }
        except Exception as exc:
            return {"nodes": 0, "edges": 0, "degraded_reason": str(exc)[:120]}

    def search_compliance_kb(
        self, db: Session, ctx: ToolContext, *, query: str
    ) -> dict[str, Any]:
        _ = db
        self._consume_budget(ctx, "search_compliance_kb")
        try:
            res = self._get_graph().search_knowledge(tenant_id=ctx.tenant_id, query=query)
            citations = res.get("citations", [])
            return {
                "citations": [
                    {"doc_id": c.get("doc_id"), "title": c.get("title"), "section": c.get("section")}
                    for c in citations[:5]
                ]
            }
        except Exception as exc:
            return {"citations": [], "degraded_reason": str(exc)[:120]}

    def check_keys_and_policies(self, db: Session, ctx: ToolContext) -> dict[str, Any]:
        self._consume_budget(ctx, "check_keys_and_policies")
        identities = (
            db.query(Identity)
            .filter(Identity.tenant_id == ctx.tenant_id)
            .limit(50)
            .all()
        )
        policies = (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.tenant_id == ctx.tenant_id, SecurityPolicy.status == "active")
            .all()
        )
        return {
            "active_identities": sum(1 for i in identities if i.status == "active"),
            "revoked_identities": sum(1 for i in identities if i.status == "revoked"),
            "active_policies": [{"name": p.name, "subject": p.subject, "version": p.version} for p in policies],
        }

    def propose_remediation_plan(
        self,
        db: Session,
        ctx: ToolContext,
        *,
        finding_ids: list[UUID],
        target_asset_ids: list[UUID],
    ) -> dict[str, Any]:
        self._consume_budget(ctx, "propose_remediation_plan")
        plan, approval = self._remediation.create_plan(
            db,
            tenant_id=ctx.tenant_id,
            actor_id=ctx.actor_id,
            correlation_id=ctx.correlation_id,
            finding_ids=finding_ids,
            target_asset_ids=target_asset_ids,
            run_id=ctx.run_id,
        )
        return {
            "plan_id": str(plan.id),
            "approval_id": str(approval.id),
            "plan_hash": plan.plan_hash,
            "status": plan.status,
            "actions_count": len(plan.actions),
        }
