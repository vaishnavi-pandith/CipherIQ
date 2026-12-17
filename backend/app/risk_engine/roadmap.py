"""Dependency-aware phased PQC migration roadmap (RISK-03, docs/specs/risk.md).

Every roadmap item is derived from tenant evidence (open findings, sessions, probe results,
identities, policies and, as an investigation cue only, ML anomaly flags). Items carry their
prerequisites, the rules they would close, the evidence that justifies them, labelled effort
assumptions and a rollback note. Order is a topological sort of the prerequisite graph, then
priority within a phase.

Urgency uses the Mosca inequality *confidentiality lifetime + migration time > time until a
cryptographically relevant quantum computer*. The last term is unknowable, so it is evaluated
under several labelled **scenarios** (10 / 15 / 20 years), never as a predicted date.

Invariants surfaced with every roadmap: incompatible recipients are held, never downgraded;
message-layer PQC never closes a classical-transport finding; nothing here executes anything —
actions go through the plan_hash approval gateway.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.models import Asset, Finding, Identity, NetworkSession, SecurityPolicy

ROADMAP_VERSION = "roadmap/1"
THREAT_SCENARIOS_YEARS = (10, 15, 20)
CRITICALITY_WEIGHT = {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.3}
SEVERITY_WEIGHT = {"critical": 1.0, "high": 0.8, "medium": 0.6, "low": 0.4, "info": 0.2}

PHASES = {
    0: ("Evidence", "Close blind spots before changing anything"),
    1: ("Transport hygiene", "Remove plaintext, deprecated TLS, weak and non-forward-secret suites"),
    2: ("Message-layer PQC", "Protect content end-to-end with HYBRID_PQC_V1 regardless of transport"),
    3: ("Transport PQC", "Hybrid ML-KEM key establishment on MTA/IMAP TLS"),
    4: ("Verify & reassess", "Independent before/after verification, then recompute the roadmap"),
}

INVARIANTS = [
    "Recipients without a trusted HYBRID_PQC_V1 key are held, never silently downgraded for delivery.",
    "Message-layer PQC improves content protection but never closes a classical-transport finding.",
    "This roadmap proposes; every change still needs an approved plan_hash and execution-time revalidation.",
    "Effort and migration-time figures are labelled assumptions, not measurements.",
]


@dataclass(frozen=True)
class ActionTemplate:
    action_id: str
    title: str
    phase: int
    closes: tuple[str, ...]
    prerequisites: tuple[str, ...]
    effort: str
    migration_years: float
    owner_role: str
    controls: tuple[str, ...]
    rollback: str
    assumptions: tuple[str, ...]
    quantum_relevant: bool = False


ACTIONS: dict[str, ActionTemplate] = {
    a.action_id: a
    for a in (
        ActionTemplate(
            "A0_COLLECT_EVIDENCE", "Collect missing evidence with an authorized active probe", 0,
            ("OBSERVABILITY_GAP",), (), "assumption: < 1 hour per asset", 0.0, "analyst",
            ("POST /api/v1/scans",), "Read-only; nothing to roll back.",
            ("Asset is inside an unexpired authorized scope.",
             "Passive TLS 1.3 hides certificates; a probe shows the server now, not historical sessions."),
        ),
        ActionTemplate(
            "A1_TRANSPORT_BASELINE", "Require STARTTLS and TLS 1.2+ with forward-secret AEAD suites", 1,
            ("MAIL_PLAINTEXT", "UPGRADE_MISSING", "TLS_DEPRECATED", "TLS_WEAK_CIPHER", "KEX_NO_FS"), (),
            "assumption: 1-3 days incl. change window", 0.1, "operator",
            ("STARTTLS_REQUIRED", "TLSv1.2+", "ECDHE/TLS1.3 AEAD only"),
            "Restore previous MTA TLS policy file; keep plaintext disabled for confidential flows.",
            ("Peers that cannot negotiate TLS 1.2 are identified first (legacy relays).",
             "A maintenance window is approved."),
            quantum_relevant=True,
        ),
        ActionTemplate(
            "A2_CERTIFICATES", "Replace invalid, expired or self-signed server certificates", 1,
            ("CERT_INVALID",), (), "assumption: 0.5-1 day", 0.05, "operator",
            ("VALID_X509_CA", "hostname match"), "Re-deploy the previous certificate chain.",
            ("A trusted CA (lab or enterprise) can issue for the hostname.",),
        ),
        ActionTemplate(
            "A3_ENROLL_KEYS", "Enroll HYBRID_PQC_V1 recipient keys (ML-KEM-768 + X25519, ML-DSA-65)", 2,
            (), (), "assumption: 1-2 days per user population", 0.3, "endpoint",
            ("FIPS 203 ML-KEM-768", "FIPS 204 ML-DSA-65", "proof-of-possession enrollment"),
            "Revoke the new key epoch; previous epochs stay valid for decryption.",
            ("Endpoints run the CipherIQ local agent.", "Key directory is reachable and audited."),
            quantum_relevant=True,
        ),
        ActionTemplate(
            "A4_ENFORCE_WRAPPING", "Enforce endpoint message protection (required_profile = HYBRID_PQC_V1)", 2,
            (), ("A3_ENROLL_KEYS",), "assumption: 1 day + pilot", 0.5, "approver",
            ("HYBRID_PQC_V1 policy", "application/x-cipheriq-envelope"),
            "Set the policy back to draft; already-protected messages stay protected.",
            ("Recipient keys exist for the protected population (A3).",),
            quantum_relevant=True,
        ),
        ActionTemplate(
            "A5_HOLD_INCOMPATIBLE", "Hold, never downgrade, mail to recipients without trusted PQC keys", 2,
            (), ("A4_ENFORCE_WRAPPING",), "assumption: same change as A4", 0.0, "approver",
            ("fail-closed hold queue",), "Release held mail only through an approved exception.",
            ("Business owners accept delayed delivery over silent downgrade.",),
        ),
        ActionTemplate(
            "A6_HYBRID_TLS", "Enable X25519MLKEM768 hybrid key exchange on MTA/IMAP TLS", 3,
            ("KEX_CLASSICAL",), ("A1_TRANSPORT_BASELINE",), "assumption: 2-5 days incl. interop testing", 1.0,
            "operator", ("X25519MLKEM768", "TLS 1.3"),
            "Remove the hybrid group from the server preference list; classical X25519 remains.",
            ("Server TLS stack supports ML-KEM groups (e.g. OpenSSL 3.5+).",
             "Peers that do not offer hybrid groups still complete classical TLS 1.3 (no hard fail)."),
            quantum_relevant=True,
        ),
        ActionTemplate(
            "A7_VERIFY", "Independent verification and roadmap reassessment", 4,
            (), ("A1_TRANSPORT_BASELINE", "A4_ENFORCE_WRAPPING", "A6_HYBRID_TLS"),
            "assumption: < 1 hour per change", 0.0, "auditor",
            ("POST /api/v1/verification/{action_id}",), "Not applicable (read-only).",
            ("Verification uses a separate service role and fresh evidence.",),
        ),
    )
}


def _mosca(lifetime_years: int, migration_years: float) -> list[dict[str, Any]]:
    out = []
    for threat in THREAT_SCENARIOS_YEARS:
        margin = threat - (lifetime_years + migration_years)
        out.append({
            "threat_years_scenario": threat,
            "exposed": margin < 0,
            "margin_years": round(margin, 2),
        })
    return out


class MigrationRoadmapService:
    def __init__(self, db: Session) -> None:
        self.db = db

    def _ml_flags(self, tenant_id: UUID) -> dict[UUID, int]:
        try:
            from app.ml_engine.service import DefaultMLAnomalyService

            _v, scored = DefaultMLAnomalyService(self.db).score_sessions(tenant_id=tenant_id, limit=500)
        except Exception:  # noqa: BLE001 - ML is an optional cue; the roadmap must not depend on it
            return {}
        flags: dict[UUID, int] = defaultdict(int)
        for item in scored:
            if item["verdict"] in {"anomalous", "borderline"} and item.get("asset_id"):
                flags[UUID(item["asset_id"])] += 1
        return flags

    def build(self, *, tenant_id: UUID, include_ml: bool = True) -> dict[str, Any]:
        assets = self.db.query(Asset).filter_by(tenant_id=tenant_id).all()
        findings = self.db.query(Finding).filter_by(tenant_id=tenant_id, status="open").all()
        sessions = self.db.query(NetworkSession).filter_by(tenant_id=tenant_id).all()
        identities = self.db.query(Identity).filter_by(tenant_id=tenant_id).all()
        policies = self.db.query(SecurityPolicy).filter_by(tenant_id=tenant_id, status="active").all()
        ml_flags = self._ml_flags(tenant_id) if include_ml else {}

        by_asset_rules: dict[UUID, dict[str, list[Finding]]] = defaultdict(lambda: defaultdict(list))
        for f in findings:
            if f.asset_id is not None:
                by_asset_rules[f.asset_id][f.rule_id].append(f)
        sessions_by_asset: dict[UUID, list[NetworkSession]] = defaultdict(list)
        for s in sessions:
            if s.asset_id is not None:
                sessions_by_asset[s.asset_id].append(s)

        active_ids = [i for i in identities if i.status == "active" and i.profile == "HYBRID_PQC_V1"]
        wrapping_enforced = any(
            (p.conditions or {}).get("required_profile") == "HYBRID_PQC_V1" for p in policies
        )
        hold_enforced = wrapping_enforced and any(
            (p.conditions or {}).get("on_incompatible", "hold") == "hold" for p in policies
        )

        status: dict[str, str] = {}
        items: dict[str, dict[str, Any]] = {}
        for action_id, tpl in ACTIONS.items():
            targets: list[Asset] = []
            finding_refs: list[str] = []
            evidence: list[str] = []
            reasons: list[str] = []
            for asset in assets:
                rules = by_asset_rules.get(asset.id, {})
                hit = [r for r in tpl.closes if r in rules]
                needs = bool(hit)
                if action_id == "A0_COLLECT_EVIDENCE":
                    no_probe = not (asset.extra_metadata or {}).get("last_probe")
                    unknown_cert = any(
                        (s.tls_fields or {}).get("cert_status", "unknown") == "unknown"
                        for s in sessions_by_asset.get(asset.id, [])
                        if (s.tls_fields or {}).get("tls_observed")
                    )
                    flagged = ml_flags.get(asset.id, 0)
                    needs = no_probe and (bool(hit) or unknown_cert or flagged > 0)
                    if needs and flagged:
                        reasons.append(f"{asset.hostname}: {flagged} session(s) flagged by the ML anomaly cue")
                    if needs and unknown_cert:
                        reasons.append(f"{asset.hostname}: certificate not visible in passive capture")
                elif action_id in {"A3_ENROLL_KEYS", "A4_ENFORCE_WRAPPING", "A5_HOLD_INCOMPATIBLE"}:
                    exposed = any(r in rules for r in ("KEX_CLASSICAL", "MAIL_PLAINTEXT", "KEX_NO_FS"))
                    needs = exposed
                if needs:
                    targets.append(asset)
                    for r in hit:
                        finding_refs += [str(f.id) for f in rules[r]]
                        for f in rules[r]:
                            evidence += [e for e in (f.evidence_ids or []) if e not in evidence]
                    if hit:
                        reasons.append(f"{asset.hostname}: open {', '.join(hit)}")

            if action_id == "A3_ENROLL_KEYS":
                if not targets:
                    st = "not_applicable"
                elif active_ids:
                    st = "completed"
                    reasons.append(f"{len(active_ids)} active HYBRID_PQC_V1 identities enrolled")
                else:
                    st = "pending"
            elif action_id == "A4_ENFORCE_WRAPPING":
                st = "completed" if wrapping_enforced else ("pending" if targets else "not_applicable")
            elif action_id == "A5_HOLD_INCOMPATIBLE":
                st = "completed" if hold_enforced else ("pending" if targets else "not_applicable")
            elif action_id == "A7_VERIFY":
                targets = [a for a in assets if by_asset_rules.get(a.id)]
                st = "pending" if targets else "not_applicable"
            else:
                st = "pending" if targets else "not_applicable"
            status[action_id] = st

            worst = max(
                (SEVERITY_WEIGHT.get(f.severity, 0.2)
                 for a in targets for r in tpl.closes for f in by_asset_rules.get(a.id, {}).get(r, [])),
                default=0.4,
            )
            urgency = 0.0
            lifetime = 0
            for a in targets:
                lifetime = max(lifetime, int(a.confidentiality_years or 0))
                exposure = 1.0 if any(
                    r in by_asset_rules.get(a.id, {}) for r in ("KEX_CLASSICAL", "MAIL_PLAINTEXT", "KEX_NO_FS")
                ) else 0.5
                urgency = max(urgency, CRITICALITY_WEIGHT.get(a.criticality, 0.5) * exposure
                              * min(1.0, (a.confidentiality_years or 0) / 10.0) * worst)
            items[action_id] = {
                "action_id": action_id,
                "title": tpl.title,
                "phase": tpl.phase,
                "status": st,
                "priority_score": round(urgency, 4),
                "asset_ids": [str(a.id) for a in targets],
                "hostnames": sorted({a.hostname for a in targets}),
                "closes_rules": list(tpl.closes),
                "open_finding_ids": finding_refs[:50],
                "evidence_ids": evidence[:50],
                "rationale": reasons[:20],
                "effort_estimate": tpl.effort,
                "migration_years_assumption": tpl.migration_years,
                "mosca_scenarios": _mosca(lifetime, tpl.migration_years) if tpl.quantum_relevant and targets else [],
                "owner_role": tpl.owner_role,
                "controls": list(tpl.controls),
                "rollback": tpl.rollback,
                "assumptions": list(tpl.assumptions),
            }

        # Prerequisite status (a not-applicable prerequisite is satisfied).
        for action_id, item in items.items():
            prereqs = []
            blocked = False
            for pre in ACTIONS[action_id].prerequisites:
                pst = status[pre]
                ok = pst in {"completed", "not_applicable"}
                blocked = blocked or not ok
                prereqs.append({"action_id": pre, "status": pst, "satisfied": ok})
            item["prerequisites"] = prereqs
            if item["status"] == "pending":
                item["status"] = "blocked" if blocked else "ready"

        ordered = self._topological(items)
        phases = []
        rank = 1
        for phase_no, (name, goal) in PHASES.items():
            phase_items = [i for i in ordered if i["phase"] == phase_no and i["status"] != "not_applicable"]
            phase_items.sort(key=lambda i: (i["status"] == "completed", -i["priority_score"], i["action_id"]))
            for i in phase_items:
                i["rank"] = rank
                rank += 1
            phases.append({"phase": phase_no, "name": name, "goal": goal, "items": phase_items})

        open_rules = {f.rule_id for f in findings}
        exposure = (
            "critical" if open_rules & {"MAIL_PLAINTEXT", "TLS_DEPRECATED", "KEX_NO_FS"}
            else "high" if "KEX_CLASSICAL" in open_rules and not wrapping_enforced
            else "mitigated_app_layer_transport_classical" if "KEX_CLASSICAL" in open_rules
            else "low" if findings or sessions else "unknown"
        )
        return {
            "roadmap_version": ROADMAP_VERSION,
            "generated_at": datetime.now(timezone.utc),
            "hndl_exposure_status": exposure,
            "threat_scenarios_years": list(THREAT_SCENARIOS_YEARS),
            "coverage": {
                "assets": len(assets),
                "assets_with_sessions": sum(1 for a in assets if sessions_by_asset.get(a.id)),
                "assets_probed": sum(1 for a in assets if (a.extra_metadata or {}).get("last_probe")),
                "open_findings": len(findings),
                "ml_cue_included": include_ml,
                "ml_flagged_assets": len(ml_flags),
            },
            "phases": phases,
            "invariants": INVARIANTS,
        }

    @staticmethod
    def _topological(items: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        order: list[str] = []
        seen: set[str] = set()

        def visit(node: str, stack: tuple[str, ...] = ()) -> None:
            if node in seen:
                return
            if node in stack:
                raise ValueError(f"roadmap prerequisite cycle at {node}")
            for pre in ACTIONS[node].prerequisites:
                visit(pre, stack + (node,))
            seen.add(node)
            order.append(node)

        for node in sorted(ACTIONS, key=lambda a: (ACTIONS[a].phase, a)):
            visit(node)
        return [items[a] for a in order]
