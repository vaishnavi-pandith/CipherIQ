/**
 * Sprint 3 mock routes: M04 anomaly engine (/ml/*, /sessions/{id}/anomaly) and RISK-03 roadmap.
 *
 * Metrics are copied from tests/benchmarks/results/ml_metrics.json (holdout split, real run of
 * backend/ml_training/train.py). Per-session scores here are SYNTHETIC illustrations derived from
 * the fixture sessions, so mock mode can demo the UI without the backend.
 */
import type { Schemas } from "@/api/client";
import type { Ctx, Route } from "./http";
import { errorResponse, json } from "./http";

const READERS = ["viewer", "analyst", "operator", "approver", "auditor", "admin"] as const;
const SCORERS = ["analyst", "auditor", "admin"] as const;

const DISCLAIMER =
  "Behavioural deviation from a synthetic lab baseline. It is a reason to collect more evidence, not proof of an attack, and it does not change the deterministic risk score.";

export const HOLDOUT_METRICS = {
  "iforest-v1": {
    precision: 0.5, recall: 0.8276, f1: 0.6234, fpr: 0.1781, fpr_seen_topologies: 0.0565, pr_auc: 0.8294, roc_auc: 0.9114,
    seen_family_recall: 0.8784, unseen_family_recall: 0.7381,
    per_family_recall: { downgrade_probe_burst: 1.0, hndl_bulk_harvest: 0.9, mitm_tls_relay: 0.4375, pqc_downgrade: 0.3333, starttls_strip: 1.0 },
  },
  "iforest-v2": {
    precision: 0.6176, recall: 0.9052, f1: 0.7343, fpr: 0.1206, fpr_seen_topologies: 0.0282, pr_auc: 0.8987, roc_auc: 0.9501,
    seen_family_recall: 0.8784, unseen_family_recall: 0.9524,
    per_family_recall: { downgrade_probe_burst: 1.0, hndl_bulk_harvest: 0.9333, mitm_tls_relay: 0.4375, pqc_downgrade: 1.0, starttls_strip: 1.0 },
  },
  rules_high: {
    precision: 0.7, recall: 0.0603, f1: 0.1111, fpr: 0.0056,
    per_family_recall: { downgrade_probe_burst: 0, hndl_bulk_harvest: 0, mitm_tls_relay: 0, pqc_downgrade: 0, starttls_strip: 1.0 },
  },
} as const;

const MODELS = [
  {
    version: "iforest-v1",
    sha256: "358b038979ce36190ad899613504c9080bfd68345710e920071257da4f166c11",
    feature_set: "session",
    feature_count: 19,
    summary: "Single Isolation Forest over per-session behaviour. Kept as the rollback target.",
    trained_on: "2026-12-18",
    threshold: 0.9466,
  },
  {
    version: "iforest-v2",
    sha256: "e21348f3ddb4a4e63f429096e4e094643840987f766bfd48aa123e607990f9b7",
    feature_set: "session+context",
    feature_count: 23,
    summary: "One forest per view (timing, volume, protocol, context), calibrated and max-combined.",
    trained_on: "2026-12-18",
    threshold: 0.9896,
  },
] as const;

const VIEWS = [
  { name: "timing", label: "Timing (RTT, handshake, jitter, retransmissions)" },
  { name: "volume", label: "Volume (duration, packets, bytes, asymmetry)" },
  { name: "protocol", label: "Protocol outcome (upgrade, alerts, resets, TLS version, key exchange)" },
  { name: "context", label: "Same-server context in this capture" },
];

type Activation = Schemas["ModelActivation"];
type Anomaly = Schemas["SessionAnomaly"];

export function createSprint3Mocks(): { routes: Record<string, Route>; reset: () => void } {
  const activations = new Map<string, Activation>();

  const active = (tenant: string): Activation =>
    activations.get(tenant) ?? {
      version: "iforest-v2",
      activated_by: null,
      activated_at: null,
      reason: "registry default",
      previous_version: null,
    };

  const modelFor = (tenant: string) => MODELS.find((m) => m.version === active(tenant).version) ?? MODELS[1];

  function score(ctx: Ctx, session: Ctx["db"]["sessions"][number], index: number): Anomaly {
    const model = modelFor(ctx.tenant);
    const base = {
      session_id: session.id,
      capture_id: session.capture_id,
      asset_id: session.asset_id ?? null,
      stream_id: session.stream_id,
      protocol: session.protocol,
      observed_at: session.observed_at,
      model_version: model.version,
      model_sha256: model.sha256,
      feature_schema_version: "cipheriq-session-fs/2",
      threshold: model.threshold,
      borderline_band: 0.02,
      coverage: 1,
      missing_features: [] as string[],
      disclaimer: `${DISCLAIMER} (mock mode: synthetic illustration)`,
    };
    const viewScores = (driving: string, value: number) =>
      VIEWS.map((v) => ({ view: v.name, label: v.label, score: v.name === driving ? value : 0.42 + (index % 5) * 0.07, novel_value: false }));
    if (session.protocol === "SMTP") {
      return {
        ...base,
        score: 0.9991,
        margin: 0.0095,
        flagged: true,
        verdict: "anomalous",
        verdict_reason: "Protocol outcome: more unusual than 99.9% of the training baseline (threshold 99.0%, chosen on validation)",
        coverage: 0.7,
        missing_features: ["tls_handshake_ms", "handshake_rtt_excess", "tls_version_ord", "kex_class", "pqc_offered_not_negotiated", "peer_kex_regression", "handshake_incomplete"],
        driving_view: "protocol",
        driving_view_label: VIEWS[2].label,
        view_scores: viewScores("protocol", 0.9991),
        top_deviations: [
          { feature: "plaintext_mail", label: "Plaintext mail commands", unit: "flag", value: 1, baseline: 0.0058, baseline_kind: "rate", direction: "present", deviation: 4.47, description: "MAIL FROM / RCPT TO / DATA seen in clear text." },
          { feature: "peer_tls_share", label: "Server's TLS share in this capture", unit: "ratio", value: 0.5, baseline: 1, baseline_kind: "median", direction: "lower", deviation: 10, description: "A plaintext session to a server that otherwise speaks TLS looks like STARTTLS stripping." },
        ],
        unobserved_features: [{ feature: "tls_handshake_ms", label: "TLS handshake latency", baseline_presence_rate: 0.994 }],
        recommended_action: "request_more_evidence",
      };
    }
    if (index % 4 === 1) {
      return {
        ...base,
        score: 0.9884,
        margin: -0.0012,
        flagged: false,
        verdict: "borderline",
        verdict_reason: "Timing: more unusual than 98.8% of the training baseline (threshold 99.0%, chosen on validation)",
        driving_view: "timing",
        driving_view_label: VIEWS[0].label,
        view_scores: viewScores("timing", 0.9884),
        top_deviations: [
          { feature: "handshake_rtt_excess", label: "TLS slower than the network explains", unit: "log ratio", value: 2.91, baseline: 0.5635, baseline_kind: "median", baseline_p05: 0.0258, baseline_p95: 0.8988, direction: "higher", deviation: 8.76, description: "An interception relay terminates TCP locally but must wait on its own upstream handshake." },
          { feature: "tls_handshake_ms", label: "TLS handshake latency", unit: "ms", value: 41.2, baseline: 2.6, baseline_kind: "median", direction: "higher", deviation: 4.1, ratio_to_baseline: 11.8, description: "ClientHello to ServerHello delay; a relay in the path adds an upstream round trip." },
        ],
        unobserved_features: [],
        recommended_action: "request_more_evidence",
      };
    }
    return {
      ...base,
      score: 0.31 + (index % 7) * 0.08,
      margin: -0.5,
      flagged: false,
      verdict: "normal",
      verdict_reason: "Within the baseline for every view",
      driving_view: "volume",
      driving_view_label: VIEWS[1].label,
      view_scores: viewScores("volume", 0.31 + (index % 7) * 0.08),
      top_deviations: [],
      unobserved_features: [],
      recommended_action: "none",
    };
  }

  const routes: Record<string, Route> = {
    "GET /api/v1/ml/model": {
      roles: READERS,
      handle: ({ tenant }) => {
        const model = modelFor(tenant);
        const metrics = HOLDOUT_METRICS[model.version];
        return json(200, {
          version: model.version,
          sha256: model.sha256,
          feature_schema_version: "cipheriq-session-fs/2",
          feature_set: model.feature_set,
          features: [],
          views: model.version === "iforest-v2" ? VIEWS.map((v) => ({ ...v, trees: 100 })) : [{ name: "session", label: "All per-session features", trees: 100 }],
          threshold: model.threshold,
          borderline_band: 0.02,
          min_coverage: 0.5,
          training: { trained_on: model.trained_on, n_trees: 100, sample_size: 256, seed: 20261218, train_rows: 1155 },
          metrics: { holdout: metrics, baseline_rules_high: HOLDOUT_METRICS.rules_high },
          activation: active(tenant),
          intended_use:
            "Flag mail sessions whose behaviour departs from the benign lab baseline so that agents and analysts collect more evidence.",
          limitations: [
            "Trained and evaluated on a synthetic cyber-range; no claim of real-world detection rates.",
            "Unseen network conditions raise false positives (held-out congested WAN); watch the drift view.",
            "Explanations are descriptive deviations from the baseline, not causal attributions.",
          ],
        });
      },
    },
    "GET /api/v1/ml/models": {
      roles: READERS,
      handle: ({ tenant }) =>
        json(200, {
          active_version: active(tenant).version,
          models: MODELS.map((m) => ({ ...m, active: m.version === active(tenant).version })),
        }),
    },
    "POST /api/v1/ml/models/{version}/activate": {
      roles: ["admin"],
      handle: async ({ request, path, tenant }) => {
        const body = (await request.json()) as { reason?: string };
        if (!body.reason || body.reason.length < 8) return errorResponse(422, "VALIDATION_ERROR", "Request payload failed schema validation");
        if (!MODELS.some((m) => m.version === path.version)) return errorResponse(404, "MODEL_NOT_FOUND", `Model ${path.version} is not registered`);
        const next: Activation = {
          version: path.version,
          activated_by: `mock-admin@${tenant}`,
          activated_at: new Date().toISOString(),
          reason: body.reason,
          previous_version: active(tenant).version,
        };
        activations.set(tenant, next);
        return json(200, next);
      },
    },
    "GET /api/v1/ml/anomalies": {
      roles: SCORERS,
      handle: (ctx) => {
        const captureId = ctx.query.capture_id ? String(ctx.query.capture_id) : null;
        const scored = ctx.db.sessions
          .filter((s) => !captureId || s.capture_id === captureId)
          .map((s, i) => score(ctx, s, i))
          .sort((a, b) => (b.score ?? -1) - (a.score ?? -1));
        const counts: Record<string, number> = {};
        for (const s of scored) counts[s.verdict] = (counts[s.verdict] ?? 0) + 1;
        return json(200, { model_version: modelFor(ctx.tenant).version, items: scored, total: scored.length, counts });
      },
    },
    "GET /api/v1/sessions/{session_id}/anomaly": {
      roles: SCORERS,
      handle: (ctx) => {
        const index = ctx.db.sessions.findIndex((s) => s.id === ctx.path.session_id);
        if (index < 0) return errorResponse(404, "SESSION_NOT_FOUND", `Session ${ctx.path.session_id} not found`);
        return json(200, score(ctx, ctx.db.sessions[index], index));
      },
    },
    "GET /api/v1/ml/drift": {
      roles: SCORERS,
      handle: ({ tenant, db }) =>
        json(200, {
          model_version: modelFor(tenant).version,
          status: db.sessions.length >= 30 ? "watch" : "insufficient_data",
          sessions_considered: db.sessions.length,
          min_sessions: 30,
          flag_rate: db.sessions.length >= 30 ? 0.041 : null,
          expected_benign_flag_rate: 0.0028,
          features: [],
        }),
    },
    "GET /api/v1/risk/roadmap": {
      roles: READERS,
      handle: ({ db }) => {
        const hosts = db.assets.map((a) => a.hostname);
        const ids = db.assets.map((a) => a.id);
        const findingIds = (rule: string) => db.findings.filter((f) => f.rule_id === rule).map((f) => f.id);
        const item = (o: Partial<Schemas["RoadmapItem"]> & Pick<Schemas["RoadmapItem"], "action_id" | "title" | "phase" | "status" | "rank">): Schemas["RoadmapItem"] => ({
          priority_score: 0.6,
          asset_ids: ids,
          hostnames: hosts,
          closes_rules: [],
          open_finding_ids: [],
          evidence_ids: [],
          rationale: [],
          prerequisites: [],
          effort_estimate: "assumption: 1-3 days",
          migration_years_assumption: 0.5,
          mosca_scenarios: [],
          owner_role: "operator",
          controls: [],
          rollback: "Restore the previous configuration.",
          assumptions: [],
          ...o,
        });
        const mosca = (years: number) =>
          [10, 15, 20].map((t) => ({ threat_years_scenario: t, exposed: t < 10 + years, margin_years: Math.round((t - 10 - years) * 100) / 100 }));
        return json(200, {
          roadmap_version: "roadmap/1",
          generated_at: new Date().toISOString(),
          hndl_exposure_status: "critical",
          threat_scenarios_years: [10, 15, 20],
          coverage: { assets: ids.length, assets_with_sessions: ids.length, assets_probed: 0, open_findings: db.findings.length, ml_cue_included: true, ml_flagged_assets: 1 },
          phases: [
            { phase: 0, name: "Evidence", goal: "Close blind spots before changing anything", items: [
              item({ action_id: "A0_COLLECT_EVIDENCE", title: "Collect missing evidence with an authorized active probe", phase: 0, status: "ready", rank: 1, owner_role: "analyst", closes_rules: ["OBSERVABILITY_GAP"], open_finding_ids: findingIds("OBSERVABILITY_GAP"), rationale: ["Certificate not visible in passive TLS 1.3 capture", "1 session flagged by the ML anomaly cue"], effort_estimate: "assumption: < 1 hour per asset", migration_years_assumption: 0 }),
            ] },
            { phase: 1, name: "Transport hygiene", goal: "Remove plaintext, deprecated TLS, weak and non-forward-secret suites", items: [
              item({ action_id: "A1_TRANSPORT_BASELINE", title: "Require STARTTLS and TLS 1.2+ with forward-secret AEAD suites", phase: 1, status: "ready", rank: 2, priority_score: 0.8, closes_rules: ["MAIL_PLAINTEXT", "UPGRADE_MISSING", "TLS_DEPRECATED"], open_finding_ids: [...findingIds("MAIL_PLAINTEXT"), ...findingIds("TLS_DEPRECATED")], mosca_scenarios: mosca(0.1), migration_years_assumption: 0.1 }),
            ] },
            { phase: 2, name: "Message-layer PQC", goal: "Protect content end-to-end with HYBRID_PQC_V1 regardless of transport", items: [
              item({ action_id: "A3_ENROLL_KEYS", title: "Enroll HYBRID_PQC_V1 recipient keys (ML-KEM-768 + X25519, ML-DSA-65)", phase: 2, status: "completed", rank: 4, owner_role: "endpoint", rationale: ["2 active HYBRID_PQC_V1 identities enrolled"], migration_years_assumption: 0.3 }),
              item({ action_id: "A4_ENFORCE_WRAPPING", title: "Enforce endpoint message protection (required_profile = HYBRID_PQC_V1)", phase: 2, status: "ready", rank: 3, owner_role: "approver", prerequisites: [{ action_id: "A3_ENROLL_KEYS", status: "completed", satisfied: true }], mosca_scenarios: mosca(0.5) }),
            ] },
            { phase: 3, name: "Transport PQC", goal: "Hybrid ML-KEM key establishment on MTA/IMAP TLS", items: [
              item({ action_id: "A6_HYBRID_TLS", title: "Enable X25519MLKEM768 hybrid key exchange on MTA/IMAP TLS", phase: 3, status: "blocked", rank: 5, closes_rules: ["KEX_CLASSICAL"], open_finding_ids: findingIds("KEX_CLASSICAL"), prerequisites: [{ action_id: "A1_TRANSPORT_BASELINE", status: "ready", satisfied: false }], mosca_scenarios: mosca(1), migration_years_assumption: 1, assumptions: ["Server TLS stack supports ML-KEM groups (e.g. OpenSSL 3.5+)."] }),
            ] },
            { phase: 4, name: "Verify & reassess", goal: "Independent before/after verification, then recompute the roadmap", items: [] },
          ],
          invariants: [
            "Recipients without a trusted HYBRID_PQC_V1 key are held, never silently downgraded for delivery.",
            "Message-layer PQC improves content protection but never closes a classical-transport finding.",
            "This roadmap proposes; every change still needs an approved plan_hash and execution-time revalidation.",
          ],
        });
      },
    },
  };

  return { routes, reset: () => activations.clear() };
}
