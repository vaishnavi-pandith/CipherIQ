/**
 * SYNTHETIC MOCK DATA — Sprint 3 reporting & audit endpoints.
 *
 * Loaded only when VITE_USE_MOCKS != "false". Mirrors backend `auditor` RBAC and
 * tenant isolation without leaking into the live bundle.
 */
import type { Schemas } from "@/api/client";
import { MOCK_SCOPE_ID } from "./fixtures";
import { errorResponse, filterBy, json, paginate, sha256Text, type Route } from "./http";

type Report = Schemas["ReportResponse"];
type AuditEntry = Schemas["AuditLogEntry"];

const AUDITOR = ["auditor"] as const;

interface StoredReport {
  record: Report;
  content: string;
  mediaType: string;
  filename: string;
}

const seedAuditEntries = (tenant: string): AuditEntry[] => {
  if (tenant === "tenant-b") return [];
  const base = Date.UTC(2026, 11, 17, 16, 0, 0);
  return [
    {
      id: "aud10000-0000-4000-8000-000000000001",
      actor_id: "analyst@tenant-a.local",
      action: "capture.uploaded",
      resource: "capture:ca970000-0000-4000-8000-000000000001",
      outcome: "accepted",
      correlation_id: "req-s01-upload",
      details: { filename: "s01_tls13_classical_kex.pcapng", size_bytes: 48000 },
      created_at: new Date(base + 10_000).toISOString(),
    },
    {
      id: "aud10000-0000-4000-8000-000000000002",
      actor_id: "approver@tenant-a.local",
      action: "remediation.decision",
      resource: "approval:ap990000-0000-4000-8000-000000000001",
      outcome: "denied",
      correlation_id: "req-s09-deny",
      details: { decision: "denied", reason: "Unsafe unapproved transport downgrade rejected" },
      created_at: new Date(base + 30_000).toISOString(),
    },
    {
      id: "aud10000-0000-4000-8000-000000000003",
      actor_id: "auditor@tenant-a.local",
      action: "report.generated",
      resource: "report:re900000-0000-4000-8000-000000000001",
      outcome: "succeeded",
      correlation_id: "req-rep-seed-01",
      details: { format: "json", renderer: "json", object_sha256: "a1".repeat(32) },
      created_at: new Date(base + 60_000).toISOString(),
    },
  ];
};

const buildSeededReport = (tenant: string): StoredReport[] => {
  if (tenant === "tenant-b") return [];
  const reportId = "re900000-0000-4000-8000-000000000001";
  const snapshot = {
    title: "CipherIQ Post-Quantum Readiness & Forensic Evidence Report",
    generated_at: new Date(Date.UTC(2026, 11, 17, 16, 1, 0)).toISOString(),
    execution_mode: "lab_synthetic",
    snapshot_label: "Baseline Lab Assessment (Synthetic)",
    versions: {
      software_version: "0.1.0-mock",
      rules_version: "1.0.0",
      risk_weights_version: "risk-weights-v1.0.0",
      knowledge_base_version: "kb-v1.0",
      model_profile: "synthetic-no-llm",
    },
    captures_count: 5,
    sessions_count: 5,
    findings_count: 8,
    residual_risks: [
      {
        rule_id: "KEX_CLASSICAL",
        severity: "medium",
        status: "open",
        reason: "Open classical transport/KEX finding remains open even when application-layer PQC (HYBRID_PQC_V1) is active.",
      },
    ],
    standards_mappings: [
      {
        standard: "NIST FIPS 203 (2024)",
        section: "Section 4-7 — ML-KEM Key-Encapsulation Mechanism",
        status: "affected",
        finding_ids: ["f1d10000-0000-4000-8000-000000000001"],
        attestation_disclaimer: "Engineering standards mapping only; does not constitute formal certification or audit attestation.",
      },
    ],
    limitations: [
      "Passive TLS 1.3 captures cannot decrypt server certificates; missing fields are shown as Unknown.",
      "SYNTHETIC MOCK DATA — not live production telemetry.",
    ],
    posture_after: {
      overall_status: "partial",
      coverage_ratio: 0.55,
      dimensions: [
        { dimension: "transport", score: 35, status: "failed", coverage_ratio: 1, unknown_fields: [] },
        { dimension: "message_quantum_resistance", score: 0, status: "failed", coverage_ratio: 1, unknown_fields: [] },
        { dimension: "identity_assurance", score: null, status: "unknown", coverage_ratio: 0, unknown_fields: ["server_certificate"] },
      ],
    },
  };
  const content = JSON.stringify(snapshot, null, 2);
  return [
    {
      filename: `cipheriq-report-${reportId}.json`,
      mediaType: "application/json; charset=utf-8",
      content,
      record: {
        id: reportId,
        scope_id: MOCK_SCOPE_ID,
        format: "json",
        status: "completed",
        object_key: `tenant-a/reports/${reportId}.json`,
        object_sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        created_at: snapshot.generated_at,
        snapshot_label: "Baseline Lab Assessment (Synthetic)",
        size_bytes: content.length,
        renderer: "json",
        download_url: `/api/v1/reports/${reportId}/download`,
        evidence_manifest: [
          {
            evidence_id: "capture:ca970000-0000-4000-8000-000000000001",
            artifact_type: "pcap_capture",
            sha256: "a1".repeat(32),
            size_bytes: 48_000,
            timestamp: snapshot.generated_at,
            storage_locator: "tenant-a/captures/s01_tls13_classical_kex.pcapng",
            actor: "analyst@tenant-a.local",
            chain_of_custody: ["uploaded:s01_tls13_classical_kex.pcapng (completed)"],
          },
        ],
        snapshot_summary: snapshot,
      },
    },
  ];
};

function renderMockArtifact(
  format: string,
  reportId: string,
  scopeId: string,
  label: string | null,
  db: Parameters<Route["handle"]>[0]["db"],
): { content: string; mediaType: string; renderer: string; summary: Record<string, unknown>; manifest: Schemas["EvidenceManifestItem"][] } {
  const generatedAt = new Date().toISOString();
  const manifest: Schemas["EvidenceManifestItem"][] = db.captures.map((c) => ({
    evidence_id: `capture:${c.id}`,
    artifact_type: "pcap_capture",
    sha256: c.sha256,
    size_bytes: c.size_bytes,
    timestamp: c.created_at,
    storage_locator: `synthetic/captures/${c.filename}`,
    actor: "auditor@tenant.local",
    chain_of_custody: [`uploaded:${c.filename} (${c.status})`],
  }));

  const summary: Record<string, unknown> = {
    title: "CipherIQ Post-Quantum Readiness & Forensic Evidence Report",
    generated_at: generatedAt,
    execution_mode: "lab_synthetic",
    snapshot_label: label,
    versions: {
      software_version: "0.1.0-mock",
      rules_version: "1.0.0",
      risk_weights_version: "risk-weights-v1.0.0",
      knowledge_base_version: "kb-v1.0",
      model_profile: "synthetic-no-llm",
    },
    captures_count: db.captures.length,
    sessions_count: db.sessions.length,
    findings_count: db.findings.length,
    residual_risks: db.findings
      .filter((f) => f.status === "open" && f.rule_id === "KEX_CLASSICAL")
      .map((f) => ({
        rule_id: f.rule_id,
        severity: f.severity,
        status: f.status,
        reason: "Open classical transport/KEX finding remains open even when application-layer PQC is active.",
      })),
    standards_mappings: [
      {
        standard: "NIST FIPS 203 (2024)",
        section: "Section 4-7 — ML-KEM Key-Encapsulation Mechanism",
        status: db.findings.length > 0 ? "affected" : "no_open_findings_or_unobserved",
        finding_ids: db.findings.filter((f) => f.rule_id === "KEX_CLASSICAL").map((f) => f.id),
        attestation_disclaimer: "Engineering standards mapping only; not certification.",
      },
    ],
    limitations: [
      "Passive TLS 1.3 captures cannot inspect encrypted certificates or payloads (explicitly marked Unknown).",
      "SYNTHETIC MOCK DATA — offline UI preview only.",
    ],
    posture_after: db.posture,
  };

  if (format === "html") {
    return {
      renderer: "html_escaped",
      mediaType: "text/html; charset=utf-8",
      summary,
      manifest,
      content: `<!DOCTYPE html><html><head><meta charset="utf-8"><title>CipherIQ Report ${reportId}</title></head><body><h1>CipherIQ Forensic Report (Synthetic)</h1><p>Scope: ${scopeId}</p><p>Captures: ${db.captures.length}, Findings: ${db.findings.length}</p></body></html>`,
    };
  }
  if (format === "pdf") {
    return {
      renderer: "builtin_pdf_fallback",
      mediaType: "application/pdf",
      summary,
      manifest,
      content: `%PDF-1.4\n% CipherIQ Synthetic Report ${reportId} Scope ${scopeId}\n%%EOF\n`,
    };
  }
  return {
    renderer: "json",
    mediaType: "application/json; charset=utf-8",
    summary,
    manifest,
    content: JSON.stringify({ id: reportId, scope_id: scopeId, ...summary, evidence_manifest: manifest }, null, 2),
  };
}

export function createSprint3Mocks() {
  let reportsByTenant: Record<string, StoredReport[]> = {
    "tenant-a": buildSeededReport("tenant-a"),
    "tenant-b": buildSeededReport("tenant-b"),
  };
  let auditByTenant: Record<string, AuditEntry[]> = {
    "tenant-a": seedAuditEntries("tenant-a"),
    "tenant-b": seedAuditEntries("tenant-b"),
  };
  let idempotency = new Map<string, { fingerprint: string; reportId: string; jobId: string }>();

  const appendAudit = (tenant: string, actorId: string, action: string, resource: string, outcome: string, details: Record<string, unknown>) => {
    const list = (auditByTenant[tenant] ??= []);
    list.unshift({
      id: crypto.randomUUID(),
      actor_id: actorId,
      action,
      resource,
      outcome,
      correlation_id: `mock-corr-${list.length + 1}`,
      details,
      created_at: new Date().toISOString(),
    });
  };

  const routes: Record<string, Route> = {
    "POST /api/v1/reports": {
      roles: AUDITOR,
      handle: async ({ request, tenant, role, db }) => {
        const body = (await request.json()) as Schemas["ReportCreateRequest"];
        if (!body.scope_id || !["json", "html", "pdf"].includes(body.format ?? "json")) {
          return errorResponse(422, "VALIDATION_ERROR", "Valid scope_id and format (json|html|pdf) are required");
        }
        const idemKey = request.headers.get("Idempotency-Key");
        const fp = `${body.scope_id}|${body.format ?? "json"}|${body.snapshot_label ?? ""}`;
        if (idemKey) {
          const prev = idempotency.get(`${tenant}:${idemKey}`);
          if (prev) {
            if (prev.fingerprint !== fp) {
              return errorResponse(409, "IDEMPOTENCY_CONFLICT", "Idempotency-Key reused with different report parameters");
            }
            return json(202, {
              report_id: prev.reportId,
              job_id: prev.jobId,
              status: "completed",
              status_url: `/api/v1/reports/${prev.reportId}`,
            });
          }
        }

        const reportId = crypto.randomUUID();
        const jobId = crypto.randomUUID();
        const fmt = body.format ?? "json";
        const artifact = renderMockArtifact(fmt, reportId, body.scope_id, body.snapshot_label ?? null, db);
        const sha = await sha256Text(artifact.content);
        const stored: StoredReport = {
          filename: `cipheriq-report-${reportId}.${fmt}`,
          mediaType: artifact.mediaType,
          content: artifact.content,
          record: {
            id: reportId,
            scope_id: body.scope_id,
            format: fmt,
            status: "completed",
            object_key: `${tenant}/reports/${sha.slice(0, 16)}_cipheriq-report-${reportId}.${fmt}`,
            object_sha256: sha,
            created_at: new Date().toISOString(),
            snapshot_label: body.snapshot_label ?? null,
            size_bytes: artifact.content.length,
            renderer: artifact.renderer,
            download_url: `/api/v1/reports/${reportId}/download`,
            evidence_manifest: artifact.manifest,
            snapshot_summary: artifact.summary,
          },
        };
        (reportsByTenant[tenant] ??= []).unshift(stored);
        if (idemKey) idempotency.set(`${tenant}:${idemKey}`, { fingerprint: fp, reportId, jobId });
        appendAudit(tenant, `${role}@${tenant}.local`, "report.generated", `report:${reportId}`, "succeeded", {
          format: fmt,
          object_sha256: sha,
          size_bytes: artifact.content.length,
        });
        return json(202, {
          report_id: reportId,
          job_id: jobId,
          status: "completed",
          status_url: `/api/v1/reports/${reportId}`,
        });
      },
    },

    "GET /api/v1/reports": {
      roles: AUDITOR,
      handle: ({ tenant, query }) => {
        const items = filterBy(
          (reportsByTenant[tenant] ?? []).map((x) => x.record),
          query,
          ["format", "status", "scope_id"],
        );
        return json(200, paginate(items, query));
      },
    },

    "GET /api/v1/reports/{report_id}": {
      roles: AUDITOR,
      handle: ({ path, tenant }) => {
        const found = (reportsByTenant[tenant] ?? []).find((x) => x.record.id === path.report_id);
        return found
          ? json(200, found.record)
          : errorResponse(404, "REPORT_NOT_FOUND", `Report ${path.report_id} not found`);
      },
    },

    "GET /api/v1/reports/{report_id}/download": {
      roles: AUDITOR,
      handle: ({ path, tenant, role }) => {
        const found = (reportsByTenant[tenant] ?? []).find((x) => x.record.id === path.report_id);
        if (!found) {
          return errorResponse(404, "REPORT_NOT_FOUND", `Report ${path.report_id} not found`);
        }
        appendAudit(tenant, `${role}@${tenant}.local`, "report.downloaded", `report:${found.record.id}`, "allowed", {
          format: found.record.format,
          sha256: found.record.object_sha256,
        });
        return new Response(found.content, {
          status: 200,
          headers: {
            "Content-Type": found.mediaType,
            "Content-Disposition": `attachment; filename="${found.filename}"`,
            "X-Content-Type-Options": "nosniff",
            "X-CipherIQ-SHA256": found.record.object_sha256 ?? "",
            "X-Mock": "synthetic",
          },
        });
      },
    },

    "GET /api/v1/audit": {
      roles: AUDITOR,
      handle: ({ tenant, query }) => {
        const items = filterBy(auditByTenant[tenant] ?? [], query, ["actor_id", "action", "outcome", "correlation_id"]);
        return json(200, paginate(items, query));
      },
    },

    "GET /health/live": {
      roles: null,
      handle: () => json(200, { status: "ok", version: "0.1.0-mock", details: { mode: "synthetic-mock" } }),
    },
  };

  return {
    routes,
    reset: () => {
      reportsByTenant = {
        "tenant-a": buildSeededReport("tenant-a"),
        "tenant-b": buildSeededReport("tenant-b"),
      };
      auditByTenant = {
        "tenant-a": seedAuditEntries("tenant-a"),
        "tenant-b": seedAuditEntries("tenant-b"),
      };
      idempotency = new Map();
    },
  };
}
