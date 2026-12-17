"""6-agent LangGraph-compatible supervisor with PostgreSQL checkpoints and event stream (Dev 2)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy.orm import Session

from app.agents.llm import StructuredLLMAdapter
from app.agents.state import AgentGraphState
from app.agents.tools import AgentToolGateway, ToolContext, redact_value
from app.models.tables import AgentEvent, AgentRun
from app.outbox import emit_outbox_event


class AgentSupervisor:
    """Orchestrates Reconnaissance, Threat Intelligence, Risk Intelligence, Compliance, Remediation, and Verification."""

    def __init__(
        self,
        *,
        gateway: AgentToolGateway | None = None,
        llm: StructuredLLMAdapter | None = None,
    ) -> None:
        self._gateway = gateway or AgentToolGateway()
        self._llm = llm or StructuredLLMAdapter()

    def _emit_event(
        self,
        db: Session,
        *,
        run: AgentRun,
        agent_name: str,
        event_type: str,
        status: str,
        tool_name: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AgentEvent:
        last = (
            db.query(AgentEvent.seq)
            .filter(AgentEvent.run_id == run.id)
            .order_by(AgentEvent.seq.desc())
            .first()
        )
        seq = (last[0] + 1) if last else 1
        ev = AgentEvent(
            id=uuid4(),
            tenant_id=run.tenant_id,
            run_id=run.id,
            seq=seq,
            agent_name=agent_name,
            event_type=event_type,
            tool_name=tool_name,
            status=status,
            redacted_details=redact_value(details or {}),
        )
        db.add(ev)
        db.flush()
        return ev

    def _is_cancelled(self, db: Session, run_id: UUID) -> bool:
        db.expire_all()
        row = db.query(AgentRun.status).filter(AgentRun.id == run_id).first()
        return row is not None and row[0] == "cancelled"

    def _checkpoint(self, db: Session, run: AgentRun, state: AgentGraphState) -> None:
        run.stage = state.stage
        run.status = state.status
        run.checkpoint_ref = f"pg:agent_runs:{run.id}:rev:{run.revision}"
        run.revision += 1
        run.budget = {
            **dict(run.budget or {}),
            "stage": state.stage,
            "evidence_ids": state.evidence_ids[:100],
            "plan_ids": [str(p) for p in state.plan_ids],
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        db.commit()

    def execute_run(
        self,
        db: Session,
        *,
        run: AgentRun,
        actor_id: str,
        correlation_id: str,
    ) -> AgentGraphState:
        """Run all 6 agent roles sequentially up to AwaitingApproval (or Completed if no findings)."""
        state = AgentGraphState(
            run_id=run.id,
            tenant_id=run.tenant_id,
            actor_id=actor_id,
            scope_id=run.scope_id,
            correlation_id=correlation_id,
            objective=run.objective,
            target_asset_ids=[UUID(x) for x in (run.target_asset_ids or [])],
            stage="Investigating",
            status="running",
        )
        ctx = ToolContext(
            tenant_id=run.tenant_id,
            actor_id=actor_id,
            scope_id=run.scope_id,
            run_id=run.id,
            correlation_id=correlation_id,
            max_tool_calls=int((run.budget or {}).get("max_tool_calls", 20)),
        )

        self._emit_event(
            db,
            run=run,
            agent_name="Supervisor",
            event_type="agent.started",
            status="running",
            details={"objective": run.objective, "stage": state.stage},
        )
        self._checkpoint(db, run, state)

        try:
            # 1. Reconnaissance
            if self._is_cancelled(db, run.id):
                state.status = "cancelled"
                state.stage = "Cancelled"
                return state
            self._emit_event(
                db,
                run=run,
                agent_name="Reconnaissance",
                event_type="agent.tool_called",
                tool_name="query_assets_sessions",
                status="running",
                details={"asset_count": len(state.target_asset_ids)},
            )
            recon = self._gateway.query_assets_sessions(
                db, ctx, asset_ids=state.target_asset_ids
            )
            self._emit_event(
                db,
                run=run,
                agent_name="Reconnaissance",
                event_type="agent.tool_result",
                tool_name="query_assets_sessions",
                status="completed",
                details={"assets": len(recon["assets"]), "sessions": len(recon["sessions"])},
            )

            # 2. Threat Intelligence
            if self._is_cancelled(db, run.id):
                state.status = "cancelled"
                state.stage = "Cancelled"
                return state
            self._emit_event(
                db,
                run=run,
                agent_name="Threat Intelligence",
                event_type="agent.tool_called",
                tool_name="query_graph_template",
                status="running",
                details={"template_id": "asset_exposure_paths"},
            )
            graph_res = (
                self._gateway.query_graph_template(
                    db,
                    ctx,
                    template_id="asset_exposure_paths",
                    params={"asset_id": str(state.target_asset_ids[0])},
                )
                if state.target_asset_ids
                else {"nodes": 0, "edges": 0}
            )
            self._emit_event(
                db,
                run=run,
                agent_name="Threat Intelligence",
                event_type="agent.tool_result",
                tool_name="query_graph_template",
                status="completed",
                details=graph_res,
            )

            # 3. Risk Intelligence
            state.stage = "Assessing"
            self._checkpoint(db, run, state)
            if self._is_cancelled(db, run.id):
                state.status = "cancelled"
                state.stage = "Cancelled"
                return state

            self._emit_event(
                db,
                run=run,
                agent_name="Risk Intelligence",
                event_type="agent.tool_called",
                tool_name="query_findings",
                status="running",
            )
            findings_res = self._gateway.query_findings(
                db, ctx, asset_ids=state.target_asset_ids
            )
            posture_res = self._gateway.assess_risk_posture(db, ctx)
            state.finding_ids = [UUID(f["id"]) for f in findings_res["findings"] if f["status"] == "open"]

            # M04: behavioural anomaly cue (investigation trigger, never a severity escalator).
            self._emit_event(
                db,
                run=run,
                agent_name="Risk Intelligence",
                event_type="agent.tool_called",
                tool_name="score_session_anomalies",
                status="running",
            )
            ml_res = self._gateway.score_session_anomalies(db, ctx, asset_ids=state.target_asset_ids)
            self._emit_event(
                db,
                run=run,
                agent_name="Risk Intelligence",
                event_type="agent.tool_result",
                tool_name="score_session_anomalies",
                status="completed" if ml_res.get("model_version") else "degraded",
                details=ml_res,
            )
            state.evidence_ids = list(ctx.evidence_ids)
            decision = self._llm.summarize_stage(
                role="Risk Intelligence",
                objective=state.objective,
                facts={
                    "findings": findings_res["count"],
                    "posture": posture_res,
                    "ml_anomalies": {
                        "model_version": ml_res.get("model_version"),
                        "counts": ml_res.get("counts", {}),
                        "next_step": ml_res.get("next_step"),
                    },
                },
            )
            self._emit_event(
                db,
                run=run,
                agent_name="Risk Intelligence",
                event_type="agent.tool_result",
                tool_name="assess_risk_posture",
                status="completed",
                details={
                    "open_findings": len(state.finding_ids),
                    "ml_flagged_sessions": len(ml_res.get("flagged_sessions", [])),
                    "overall_status": posture_res.get("overall_status"),
                    "model": decision.model,
                    "rationale": decision.rationale,
                },
            )

            # 4. Compliance
            if self._is_cancelled(db, run.id):
                state.status = "cancelled"
                state.stage = "Cancelled"
                return state
            self._emit_event(
                db,
                run=run,
                agent_name="Compliance",
                event_type="agent.tool_called",
                tool_name="search_compliance_kb",
                status="running",
                details={"query": "FIPS-203 ML-KEM-768 STARTTLS RFC-3207"},
            )
            kb_res = self._gateway.search_compliance_kb(
                db, ctx, query="FIPS-203 ML-KEM-768 STARTTLS RFC-3207"
            )
            keys_res = self._gateway.check_keys_and_policies(db, ctx)
            state.citations = kb_res.get("citations", [])
            self._emit_event(
                db,
                run=run,
                agent_name="Compliance",
                event_type="agent.tool_result",
                tool_name="search_compliance_kb",
                status="completed",
                details={"citations": len(state.citations), **keys_res},
            )

            # 5. Remediation (propose-only; pauses at AwaitingApproval)
            state.stage = "Planning"
            self._checkpoint(db, run, state)
            if self._is_cancelled(db, run.id):
                state.status = "cancelled"
                state.stage = "Cancelled"
                return state

            self._emit_event(
                db,
                run=run,
                agent_name="Remediation",
                event_type="agent.tool_called",
                tool_name="propose_remediation_plan",
                status="running",
                details={"finding_count": len(state.finding_ids)},
            )
            plan_res = self._gateway.propose_remediation_plan(
                db,
                ctx,
                finding_ids=state.finding_ids,
                target_asset_ids=state.target_asset_ids,
            )
            state.plan_ids.append(UUID(plan_res["plan_id"]))
            self._emit_event(
                db,
                run=run,
                agent_name="Remediation",
                event_type="agent.tool_result",
                tool_name="propose_remediation_plan",
                status="completed",
                details=plan_res,
            )

            # 6. Verification (pre-approval readiness check; awaits human approval gate)
            self._emit_event(
                db,
                run=run,
                agent_name="Verification",
                event_type="agent.stage_changed",
                status="awaiting_approval",
                details={
                    "stage": "AwaitingApproval",
                    "plan_id": plan_res["plan_id"],
                    "plan_hash": plan_res["plan_hash"],
                    "note": "Execution blocked until human approval matches exact plan_hash",
                },
            )
            state.stage = "AwaitingApproval"
            state.status = "awaiting_approval"
            run.budget = {
                **dict(run.budget or {}),
                "tool_calls_used": ctx.tool_calls_used,
                "max_tool_calls": ctx.max_tool_calls,
            }
            self._checkpoint(db, run, state)

            emit_outbox_event(
                db,
                tenant_id=run.tenant_id,
                event_type="agent.stage_changed",
                aggregate_id=run.id,
                revision=run.revision,
                actor_id=actor_id,
                correlation_id=correlation_id,
                payload={"run_id": str(run.id), "stage": state.stage, "status": state.status},
            )
            db.commit()
            return state
        except Exception as exc:
            db.rollback()
            run_row = db.query(AgentRun).filter(AgentRun.id == run.id).first()
            if run_row is not None:
                run_row.stage = "Escalated"
                run_row.status = "failed"
                self._emit_event(
                    db,
                    run=run_row,
                    agent_name="Supervisor",
                    event_type="agent.failed",
                    status="failed",
                    details={"error": str(exc)[:200]},
                )
                db.commit()
            state.stage = "Escalated"
            state.status = "failed"
            state.error = str(exc)
            return state


def run_agent_workflow(
    db: Session,
    *,
    run: AgentRun,
    actor_id: str,
    correlation_id: str,
) -> AgentGraphState:
    """Entrypoint to execute the 6-agent workflow for a persisted AgentRun."""
    return AgentSupervisor().execute_run(
        db,
        run=run,
        actor_id=actor_id,
        correlation_id=correlation_id,
    )
