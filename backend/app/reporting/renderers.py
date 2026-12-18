"""Deterministic JSON, escaped HTML, and SSRF-safe PDF report renderers (REP-01)."""

from collections import Counter, defaultdict
from datetime import datetime
from html import escape
import json
from typing import Any

MAX_REPORT_BYTES = 10 * 1024 * 1024  # 10 MiB safety ceiling

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

RULE_CATALOG: dict[str, tuple[str, str, str]] = {
    "MAIL_PLAINTEXT": (
        "Unencrypted Mail Traffic",
        "Email content and credentials crossed the network without TLS encryption and can be read passively.",
        "Enforce STARTTLS or implicit TLS 1.3 and block plaintext mail submission.",
    ),
    "TLS_DEPRECATED": (
        "Deprecated TLS Protocol (1.0 / 1.1)",
        "Legacy TLS versions suffer from known cryptographic weaknesses and lack modern cipher protections.",
        "Disable TLS 1.0/1.1 on mail servers and enforce TLS 1.3 (or TLS 1.2+ where strictly required).",
    ),
    "TLS_WEAK_CIPHER": (
        "Weak or Legacy Cipher Suite",
        "Negotiated cipher suites use outdated primitives vulnerable to downgrade or brute-force attacks.",
        "Restrict cipher suites to modern AEAD suites (TLS_AES_256_GCM_SHA384, CHACHA20_POLY1305).",
    ),
    "CERT_INVALID": (
        "Invalid or Untrusted Server Certificate",
        "Missing, expired, self-signed, or hostname-mismatched certificates weaken authentication and enable MITM.",
        "Provision valid CA-signed certificates matching each mail server hostname.",
    ),
    "KEX_NO_FS": (
        "Key Exchange Without Forward Secrecy",
        "Static RSA key exchange lets a future key compromise decrypt every previously recorded session.",
        "Disable static RSA key exchange and enforce ephemeral ECDHE / hybrid PQC groups.",
    ),
    "KEX_CLASSICAL": (
        "Classical-Only Key Exchange (Quantum Vulnerable)",
        "ECDHE/X25519 protects against today's attackers, but captured traffic can be decrypted by future quantum computers (HNDL).",
        "Keep local HYBRID_PQC_V1 mail wrapping active and plan transport migration to X25519MLKEM768.",
    ),
    "UPGRADE_MISSING": (
        "STARTTLS Upgrade Missing",
        "SMTP session continued without upgrading to encrypted transport when TLS should have been negotiated.",
        "Require STARTTLS before authentication or mail relay and monitor for stripping attacks.",
    ),
    "OBSERVABILITY_GAP": (
        "Encrypted Session Payload Not Directly Observable",
        "TLS 1.3 encrypts certificates and mail payloads; passive capture alone cannot verify hidden fields.",
        "Correlate passive captures with trusted endpoint receipts rather than assuming missing data means safety.",
    ),
    "HYBRID_KEX_OBSERVED": (
        "Hybrid Post-Quantum Key Exchange Observed",
        "Session negotiated a quantum-resistant hybrid group such as X25519MLKEM768.",
        "Maintain hybrid PQC enforcement across endpoints and gateways.",
    ),
}

DIMENSION_LABELS: dict[str, str] = {
    "transport": "Transport Security",
    "message_quantum_resistance": "Message Quantum Resistance",
    "identity_assurance": "Identity Assurance",
    "message_integrity": "Message Integrity",
    "key_management": "Key Management",
}


def _esc(value: Any) -> str:
    if value is None:
        return "Unknown"
    return escape(str(value), quote=True)


def _fmt_pct(ratio: Any) -> str:
    if ratio is None:
        return "Unknown"
    try:
        return f"{round(float(ratio) * 100)}%"
    except (TypeError, ValueError):
        return _esc(ratio)


def _fmt_bytes(size: Any) -> str:
    if size is None:
        return "Unknown"
    try:
        n = int(size)
    except (TypeError, ValueError):
        return _esc(size)
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KiB"
    return f"{n / (1024 * 1024):.1f} MiB"


def _fmt_ts(raw: Any) -> str:
    if not raw:
        return "Unknown"
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return str(raw)


def _pill(text: str, tone: str) -> str:
    tones = {
        "critical": "background:#FDECEC;color:#9B1C1C;border:1px solid #F5C2C2;",
        "high": "background:#FFF1E6;color:#9A3412;border:1px solid #F7C7A3;",
        "medium": "background:#FFF4E0;color:#7A4B00;border:1px solid #F3D19C;",
        "low": "background:#EEF4FF;color:#003B99;border:1px solid #BFD4F7;",
        "info": "background:#F1F5F9;color:#334155;border:1px solid #CBD5E1;",
        "good": "background:#EAF7EF;color:#16653A;border:1px solid #BFE5CD;",
    }
    style = tones.get(tone, tones["info"])
    return (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:999px;'
        f'font-size:10px;font-weight:700;letter-spacing:0.03em;{style}">{_esc(text)}</span>'
    )


def _status_pill(status: Any) -> str:
    s = str(status or "unknown").lower()
    if s in {"passed", "pass", "verified", "ok", "parsed", "completed"}:
        return _pill(s.upper(), "good")
    if s in {"failed", "fail", "critical"}:
        return _pill(s.upper(), "critical")
    if s in {"partial", "warning", "mitigated_app_layer_transport_classical"}:
        return _pill("PARTIAL", "medium")
    return _pill("NOT ENOUGH EVIDENCE" if s == "unknown" else s.upper(), "info")


def _severity_pill(sev: Any) -> str:
    s = str(sev or "info").lower()
    return _pill(s.upper(), s if s in _SEVERITY_ORDER else "info")


def blocked_url_fetcher(url: str, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
    """Fail closed if WeasyPrint attempts to resolve any external or local URI."""
    raise ValueError(f"External URL fetching is disabled during PDF rendering: {url}")


def render_json(snapshot: dict[str, Any]) -> bytes:
    """Serialize immutable snapshot as canonical UTF-8 JSON."""
    payload = (json.dumps(snapshot, indent=2, sort_keys=True, default=str) + "\n").encode("utf-8")
    if len(payload) > MAX_REPORT_BYTES:
        raise ValueError(f"JSON report exceeds maximum size of {MAX_REPORT_BYTES} bytes")
    return payload


def render_html(snapshot: dict[str, Any]) -> bytes:
    """Render an escaped, executive-friendly self-contained HTML5 report for browser and WeasyPrint PDF."""
    tenant = snapshot.get("tenant") or {}
    scope = snapshot.get("scope") or {}
    versions = snapshot.get("versions") or {}
    posture = snapshot.get("posture") or {}
    after_posture = posture.get("after") or {}
    before_posture = posture.get("before") or {}
    captures = snapshot.get("captures") or []
    sessions = snapshot.get("sessions") or []
    findings = snapshot.get("findings") or []
    residual = snapshot.get("residual_risks") or []
    standards = snapshot.get("standards_mappings") or []
    manifest = snapshot.get("evidence_manifest") or []
    limitations = snapshot.get("limitations") or []
    verifications = snapshot.get("verification") or []

    # Aggregate findings cleanly by rule_id for human-readable executive clarity
    grouped_findings: dict[str, dict[str, Any]] = {}
    sev_counts: Counter[str] = Counter()
    open_count = 0
    for f in findings:
        rule_id = str(f.get("rule_id") or "UNKNOWN_RULE")
        sev = str(f.get("severity") or "info").lower()
        status = str(f.get("status") or "open").lower()
        if status == "open":
            open_count += 1
            sev_counts[sev] += 1
        bucket = grouped_findings.setdefault(
            rule_id,
            {
                "rule_id": rule_id,
                "severity": sev,
                "total": 0,
                "open": 0,
                "visibilities": Counter(),
                "reasons": [],
            },
        )
        bucket["total"] += 1
        if status == "open":
            bucket["open"] += 1
        if _SEVERITY_ORDER.get(sev, 9) < _SEVERITY_ORDER.get(bucket["severity"], 9):
            bucket["severity"] = sev
        bucket["visibilities"][str(f.get("visibility") or "unknown")] += 1
        reason = f.get("unknown_reason")
        if reason and reason not in bucket["reasons"]:
            bucket["reasons"].append(str(reason))

    sorted_groups = sorted(
        grouped_findings.values(),
        key=lambda g: (_SEVERITY_ORDER.get(g["severity"], 9), -g["open"], -g["total"], g["rule_id"]),
    )

    finding_cards_html = ""
    for g in sorted_groups:
        rule_id = g["rule_id"]
        title, why, action = RULE_CATALOG.get(
            rule_id,
            (
                rule_id.replace("_", " ").title(),
                "Rule triggered on observed traffic within this authorized scope.",
                "Inspect the affected sessions in CipherIQ Findings and plan scoped remediation.",
            ),
        )
        vis_summary = ", ".join(f"{k}: {v}" for k, v in g["visibilities"].items())
        extra_note = f"<div class=\"note\">Observability note: {_esc(g['reasons'][0])}</div>" if g["reasons"] else ""
        finding_cards_html += (
            f"<tr>"
            f"<td style=\"width:28%\"><strong>{_esc(title)}</strong><br/>"
            f"<code class=\"tag\">{_esc(rule_id)}</code></td>"
            f"<td style=\"width:12%\">{_severity_pill(g['severity'])}</td>"
            f"<td style=\"width:12%\"><strong>{g['open']}</strong> open<br/><small>{g['total']} total</small></td>"
            f"<td style=\"width:48%\">{_esc(why)}<br/>"
            f"<span class=\"rec\"><strong>Next step:</strong> {_esc(action)}</span>"
            f"{extra_note}<small class=\"muted\">Visibility: {_esc(vis_summary)}</small></td>"
            f"</tr>"
        )
    if not finding_cards_html:
        finding_cards_html = '<tr><td colspan="4">No findings recorded for this scope yet.</td></tr>'

    # Severity summary pills
    sev_pills = " ".join(
        _pill(f"{sev.title()}: {sev_counts[sev]}", sev)
        for sev in ("critical", "high", "medium", "low", "info")
        if sev_counts.get(sev, 0) > 0
    ) or _pill("0 Open Findings", "good")

    # Dimension readiness rows with visual bars
    dim_rows = ""
    for d in (after_posture.get("dimensions") or []):
        raw_dim = str(d.get("dimension") or "unknown")
        label = DIMENSION_LABELS.get(raw_dim, raw_dim.replace("_", " ").title())
        score = d.get("score")
        score_num = float(score) if isinstance(score, (int, float)) else None
        bar_w = max(0, min(100, round(score_num))) if score_num is not None else 0
        bar_color = "#16A34A" if bar_w >= 80 else ("#D97706" if bar_w >= 40 else "#DC2626")
        score_cell = (
            f"<strong>{round(score_num)} / 100</strong>"
            f"<div class=\"bar-bg\"><div class=\"bar-fill\" style=\"width:{bar_w}%;background:{bar_color}\"></div></div>"
            if score_num is not None
            else "<span class=\"muted\">Unknown</span>"
        )
        unknowns = ", ".join(d.get("unknown_fields") or []) or "None"
        dim_rows += (
            f"<tr>"
            f"<td><strong>{_esc(label)}</strong></td>"
            f"<td>{score_cell}</td>"
            f"<td>{_status_pill(d.get('status'))}</td>"
            f"<td>{_fmt_pct(d.get('coverage_ratio'))}</td>"
            f"<td><small>{_esc(unknowns)}</small></td>"
            f"</tr>"
        )
    if not dim_rows:
        dim_rows = '<tr><td colspan="5">No posture dimensions evaluated yet (status: not enough evidence).</td></tr>'

    # Verification summary
    verification_rows = "".join(
        f"<tr><td><code>{_esc(str(v.get('id'))[:12])}…</code></td>"
        f"<td>{_status_pill(v.get('verdict'))}</td>"
        f"<td>{_esc(v.get('verifier_actor'))}</td>"
        f"<td>{len(v.get('evidence_ids') or [])} artifact(s)</td></tr>"
        for v in verifications
    ) or '<tr><td colspan="4">Not enough evidence yet — no independent verification receipts submitted in this snapshot.</td></tr>'

    # Grouped residual risks
    res_grouped: dict[tuple[str, str, str, str], int] = Counter()
    for r in residual:
        res_grouped[
            (
                str(r.get("rule_id") or "UNKNOWN"),
                str(r.get("severity") or "info").lower(),
                str(r.get("status") or "open"),
                str(r.get("reason") or ""),
            )
        ] += 1
    residual_rows = "".join(
        f"<tr><td><code>{_esc(rule)}</code></td><td>{_severity_pill(sev)}</td>"
        f"<td>{cnt}</td><td>{_esc(reason)}</td></tr>"
        for (rule, sev, _st, reason), cnt in sorted(
            res_grouped.items(), key=lambda kv: (_SEVERITY_ORDER.get(kv[0][1], 9), -kv[1])
        )
    ) or '<tr><td colspan="4">No open classical transport or observability residual risks recorded.</td></tr>'

    # Captures table
    capture_rows = "".join(
        f"<tr><td><strong>{_esc(c.get('filename'))}</strong></td>"
        f"<td>{_fmt_bytes(c.get('size_bytes'))}</td>"
        f"<td>{_status_pill(c.get('status'))}</td>"
        f"<td>{_esc(str(c.get('visibility') or 'unknown').title())}</td>"
        f"<td><code>{_esc(c.get('sha256'))}</code></td></tr>"
        for c in captures
    ) or '<tr><td colspan="5">No captures recorded for this scope.</td></tr>'

    # Grouped protocol/crypto traffic summary (keeps 200+ sessions scannable)
    traffic_groups: Counter[tuple[str, str, str, str]] = Counter()
    for s in sessions:
        traffic_groups[
            (
                str(s.get("protocol") or "Unknown"),
                str(s.get("tls_version") or "None / Cleartext"),
                str(s.get("negotiated_group") or "None / Hidden"),
                str(s.get("visibility") or "unknown"),
            )
        ] += 1
    traffic_rows = "".join(
        f"<tr><td><strong>{_esc(proto)}</strong></td>"
        f"<td>{_esc(tls)}</td>"
        f"<td><code>{_esc(grp)}</code></td>"
        f"<td>{_esc(vis.title())}</td>"
        f"<td><strong>{cnt}</strong></td></tr>"
        for (proto, tls, grp, vis), cnt in traffic_groups.most_common(20)
    ) or '<tr><td colspan="5">No network sessions observed.</td></tr>'

    # Standards mapping table (compact finding count + sample)
    standards_rows = ""
    for st in standards:
        f_ids = st.get("finding_ids") or []
        f_summary = f"{len(f_ids)} finding(s)" if f_ids else "None linked"
        standards_rows += (
            f"<tr><td><strong>{_esc(st.get('standard'))}</strong><br/><small>{_esc(st.get('section'))}</small></td>"
            f"<td>{_status_pill(st.get('status'))}</td>"
            f"<td>{f_summary}</td>"
            f"<td>{_esc(st.get('missing_evidence') or st.get('note'))}<br/>"
            f"<small class=\"muted\">{_esc(st.get('attestation_disclaimer'))}</small></td></tr>"
        )

    # Evidence manifest
    manifest_rows = "".join(
        f"<tr><td><code>{_esc(m.get('evidence_id'))}</code></td>"
        f"<td>{_esc(m.get('artifact_type'))}</td>"
        f"<td>{_fmt_bytes(m.get('size_bytes'))}</td>"
        f"<td><code>{_esc(m.get('sha256'))}</code></td>"
        f"<td>{_esc(m.get('actor'))}</td></tr>"
        for m in manifest
    ) or '<tr><td colspan="5">No evidence artifacts recorded.</td></tr>'

    limitation_items = "".join(f"<li>{_esc(lim)}</li>" for lim in limitations)

    after_status = str(after_posture.get("overall_status") or "unknown").lower()
    before_status = str(before_posture.get("overall_status") or "unknown").lower()
    coverage_pct = _fmt_pct(after_posture.get("coverage_ratio"))
    latest_verdict = verifications[0].get("verdict") if verifications else "unknown"

    if after_status == "failed":
        posture_explain = "Open critical transport violations override higher message-layer PQC scores."
    elif after_status == "passed":
        posture_explain = "All evaluated checks pass policy thresholds with sufficient evidence."
    else:
        posture_explain = "Required evidence is missing or incomplete; CipherIQ never guesses a passing score."

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{_esc(snapshot.get('title'))}</title>
  <style>
    @page {{
      size: A4 portrait;
      margin: 1.3cm 1.3cm 1.5cm;
      @bottom-left {{
        content: "CipherIQ · Post-Quantum Readiness & Forensic Evidence Report";
        font-family: "DejaVu Sans", Arial, sans-serif;
        font-size: 8pt;
        color: #64748b;
      }}
      @bottom-right {{
        content: "Page " counter(page) " of " counter(pages);
        font-family: "DejaVu Sans", Arial, sans-serif;
        font-size: 8pt;
        color: #64748b;
      }}
    }}
    body {{
      font-family: "DejaVu Sans", Arial, Helvetica, sans-serif;
      color: #0b1a33;
      margin: 0;
      padding: 18px;
      font-size: 10pt;
      line-height: 1.42;
      background: #ffffff;
    }}
    .hero {{
      background: #0a66ff;
      color: #ffffff;
      border-radius: 10px;
      padding: 16px 20px;
      margin-bottom: 14px;
    }}
    .hero h1 {{
      margin: 0 0 4px;
      font-size: 17pt;
      color: #ffffff;
      border: none;
      padding: 0;
    }}
    .hero-sub {{
      font-size: 9.5pt;
      color: #dbeafe;
      margin: 0;
    }}
    .hero-meta {{
      margin-top: 10px;
      padding-top: 8px;
      border-top: 1px solid #3b82f6;
      font-size: 8.5pt;
      color: #eff6ff;
    }}
    .kpi-grid {{
      display: table;
      width: 100%;
      table-layout: fixed;
      border-spacing: 8px 0;
      margin: 0 -8px 14px;
    }}
    .kpi-card {{
      display: table-cell;
      vertical-align: top;
      background: #f8faff;
      border: 1px solid #cbd8ec;
      border-radius: 8px;
      padding: 10px 11px;
    }}
    .kpi-label {{
      font-size: 7.5pt;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #475569;
      margin-bottom: 5px;
    }}
    .kpi-val {{
      font-size: 15pt;
      font-weight: 700;
      color: #0b1a33;
      margin: 2px 0 4px;
    }}
    .kpi-note {{
      font-size: 8pt;
      color: #475569;
      line-height: 1.3;
    }}
    h2 {{
      color: #003b99;
      font-size: 12pt;
      border-bottom: 1.5px solid #cbd8ec;
      padding-bottom: 4px;
      margin: 16px 0 8px;
      page-break-after: avoid;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin: 6px 0 12px;
      font-size: 8.5pt;
    }}
    th, td {{
      border: 1px solid #dce6f5;
      padding: 6px 8px;
      text-align: left;
      vertical-align: top;
    }}
    th {{
      background: #eef4ff;
      color: #0b1a33;
      font-size: 8pt;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }}
    tr {{
      page-break-inside: avoid;
    }}
    code {{
      font-family: "DejaVu Sans Mono", Consolas, monospace;
      font-size: 7.8pt;
      word-break: break-all;
      color: #1e3a8a;
    }}
    .hero code {{
      color: #ffffff;
      background: rgba(255, 255, 255, 0.16);
      padding: 1px 5px;
      border-radius: 4px;
    }}
    code.tag {{
      background: #eef4ff;
      padding: 1px 5px;
      border-radius: 4px;
      display: inline-block;
      margin-top: 3px;
    }}
    .bar-bg {{
      width: 100%;
      height: 6px;
      background: #e2e8f0;
      border-radius: 999px;
      margin-top: 4px;
      overflow: hidden;
    }}
    .bar-fill {{
      height: 6px;
      border-radius: 999px;
    }}
    .rec {{
      display: block;
      margin-top: 3px;
      color: #0f172a;
    }}
    .note {{
      margin-top: 3px;
      padding: 3px 6px;
      background: #fffbeb;
      border-left: 2px solid #d97706;
      font-size: 8pt;
      color: #78350f;
    }}
    .muted {{
      color: #64748b;
    }}
    .callout {{
      background: #f5f8ff;
      border-left: 4px solid #0a66ff;
      padding: 8px 12px;
      margin: 8px 0 12px;
      font-size: 8.5pt;
      border-radius: 0 6px 6px 0;
    }}
    ul {{
      margin: 6px 0 12px;
      padding-left: 18px;
      font-size: 8.5pt;
    }}
    li {{
      margin-bottom: 4px;
    }}
    .footer-versions {{
      margin-top: 12px;
      padding-top: 8px;
      border-top: 1px solid #e2e8f0;
      font-size: 7.8pt;
      color: #64748b;
    }}
  </style>
</head>
<body>
  <div class="hero">
    <h1>{_esc(snapshot.get('title'))}</h1>
    <p class="hero-sub">Snapshot: <strong>{_esc(snapshot.get('snapshot_label') or 'Standard Snapshot')}</strong> &nbsp;&middot;&nbsp; Generated {_esc(_fmt_ts(snapshot.get('generated_at')))}</p>
    <div class="hero-meta">
      <strong>Tenant:</strong> {_esc(tenant.get('name'))} (<code>{_esc(tenant.get('id'))}</code>) &nbsp;|&nbsp;
      <strong>Scope:</strong> {_esc(scope.get('name'))} (<code>{_esc(scope.get('id'))}</code>) &nbsp;|&nbsp;
      <strong>Mode:</strong> {_esc(snapshot.get('execution_mode'))}
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi-card">
      <div class="kpi-label">Overall Posture</div>
      <div style="margin:4px 0;">{_status_pill(after_status)}</div>
      <div class="kpi-note">{_esc(posture_explain)}<br/>Before: {_esc(before_status.title())} &rarr; After: {_esc(after_status.title())}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Evidence Coverage</div>
      <div class="kpi-val">{_esc(coverage_pct)}</div>
      <div class="kpi-note">Proportion of security checks backed by direct packet or endpoint observation.</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Open Findings</div>
      <div class="kpi-val">{open_count} <span style="font-size:9pt;font-weight:400;color:#64748b;">/ {len(findings)} total</span></div>
      <div style="margin-top:4px;line-height:1.6;">{sev_pills}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Verification &amp; Scope</div>
      <div style="margin:4px 0;">{_status_pill(latest_verdict)}</div>
      <div class="kpi-note">{len(captures)} captures &middot; {len(sessions)} sessions &middot; {len(manifest)} SHA-256 artifacts</div>
    </div>
  </div>

  <h2>1. Key Findings Explained</h2>
  <p class="muted" style="font-size:8.5pt;margin:0 0 6px;">Findings are grouped by cryptographic or protocol rule so teams can see why each issue matters and what action addresses it.</p>
  <table>
    <thead><tr><th>Finding &amp; Rule ID</th><th>Severity</th><th>Count</th><th>Why It Matters &amp; Recommended Action</th></tr></thead>
    <tbody>{finding_cards_html}</tbody>
  </table>

  <h2>2. Five-Dimension Quantum Readiness</h2>
  <table>
    <thead><tr><th>Dimension</th><th>Score (0-100)</th><th>Status</th><th>Coverage</th><th>Unobserved Fields</th></tr></thead>
    <tbody>{dim_rows}</tbody>
  </table>

  <h2>3. Message Protection vs. Mail Transport (Honest Separation)</h2>
  <div class="callout">
    <strong>Why these are reported separately:</strong> Local endpoint wrapping (<code>HYBRID_PQC_V1</code>) protects email contents end-to-end between enrolled endpoints, but it does <em>not</em> automatically upgrade underlying SMTP/IMAP server transport. Open transport findings remain listed until fixed separately.
  </div>
  <table>
    <thead><tr><th>Verification ID</th><th>Message Verification Verdict</th><th>Verifier Actor</th><th>Evidence</th></tr></thead>
    <tbody>{verification_rows}</tbody>
  </table>
  <table>
    <thead><tr><th>Remaining Transport / Risk Rule</th><th>Severity</th><th>Open Count</th><th>Residual Risk Detail</th></tr></thead>
    <tbody>{residual_rows}</tbody>
  </table>

  <h2>4. Authorized Captures &amp; Traffic Summary</h2>
  <table>
    <thead><tr><th>Capture Filename</th><th>Size</th><th>Status</th><th>Visibility</th><th>SHA-256 Integrity Digest</th></tr></thead>
    <tbody>{capture_rows}</tbody>
  </table>
  <table>
    <thead><tr><th>Protocol</th><th>TLS Version</th><th>Negotiated Key Exchange</th><th>Visibility</th><th>Sessions</th></tr></thead>
    <tbody>{traffic_rows}</tbody>
  </table>

  <h2>5. Standards Reference Mapping (Non-Certification)</h2>
  <table>
    <thead><tr><th>Standard &amp; Section</th><th>Status</th><th>Linked Findings</th><th>Notes &amp; Disclaimer</th></tr></thead>
    <tbody>{standards_rows}</tbody>
  </table>

  <h2>6. SHA-256 Evidence Manifest &amp; Limitations</h2>
  <table>
    <thead><tr><th>Evidence ID</th><th>Type</th><th>Size</th><th>SHA-256 Digest</th><th>Actor</th></tr></thead>
    <tbody>{manifest_rows}</tbody>
  </table>
  <ul>{limitation_items}</ul>
  <div class="footer-versions">
    Software: <code>{_esc(versions.get('software_version'))}</code> &middot;
    Rules: <code>{_esc(versions.get('rules_version'))}</code> &middot;
    Risk Weights: <code>{_esc(versions.get('risk_weights_version'))}</code> &middot;
    Knowledge Base: <code>{_esc(versions.get('knowledge_base_version'))}</code>
  </div>
</body>
</html>
"""
    encoded = html_doc.encode("utf-8")
    if len(encoded) > MAX_REPORT_BYTES:
        raise ValueError(f"HTML report exceeds maximum size of {MAX_REPORT_BYTES} bytes")
    return encoded


def _pdf_escape(text: str) -> str:
    ascii_safe = text.encode("latin-1", "replace").decode("latin-1")
    return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _render_builtin_pdf(snapshot: dict[str, Any]) -> bytes:
    """Deterministic zero-dependency %PDF-1.4 fallback when WeasyPrint/GTK is unavailable."""
    tenant = snapshot.get("tenant") or {}
    scope = snapshot.get("scope") or {}
    posture = (snapshot.get("posture") or {}).get("after") or {}
    findings = snapshot.get("findings") or []
    captures = snapshot.get("captures") or []
    manifest = snapshot.get("evidence_manifest") or []

    lines: list[str] = [
        str(snapshot.get("title") or "CipherIQ Report"),
        f"Generated: {snapshot.get('generated_at')} | Mode: {snapshot.get('execution_mode')}",
        f"Tenant: {tenant.get('name')} ({tenant.get('id')})",
        f"Scope: {scope.get('name')} ({scope.get('id')})",
        f"Label: {snapshot.get('snapshot_label') or 'Standard Snapshot'}",
        f"Posture: {posture.get('overall_status')} | Coverage: {posture.get('coverage_ratio')}",
        f"Captures: {len(captures)} | Findings: {len(findings)} | Evidence Items: {len(manifest)}",
        "--- Findings Summary ---",
    ]
    for f in findings[:15]:
        lines.append(
            f"- {f.get('rule_id')} [{f.get('severity')}/{f.get('status')}] vis={f.get('visibility')}"
        )
    lines.append("--- Evidence Manifest (SHA-256) ---")
    for m in manifest[:10]:
        lines.append(f"- {m.get('evidence_id')} sha256={m.get('sha256')}")
    lines.append("Disclaimer: Standards mapping only; not certification or audit attestation.")

    content_ops = ["BT", "/F1 10 Tf", "40 760 Td", "14 TL"]
    for idx, line in enumerate(lines[:48]):
        escaped = _pdf_escape(line[:110])
        if idx == 0:
            content_ops.append(f"({escaped}) Tj")
        else:
            content_ops.append(f"T* ({escaped}) Tj")
    content_ops.append("ET")
    stream_bytes = "\n".join(content_ops).encode("latin-1")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        b"5 0 obj\n<< /Length "
        + str(len(stream_bytes)).encode("ascii")
        + b" >>\nstream\n"
        + stream_bytes
        + b"\nendstream\nendobj\n",
    ]

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(buf)


def render_pdf(snapshot: dict[str, Any], html_bytes: bytes) -> tuple[bytes, str]:
    """Render PDF using WeasyPrint with blocked external URL fetching, or deterministic fallback."""
    if len(html_bytes) > MAX_REPORT_BYTES:
        raise ValueError(f"HTML input exceeds maximum size of {MAX_REPORT_BYTES} bytes")

    try:
        import weasyprint  # type: ignore[import-not-found]

        pdf_bytes = weasyprint.HTML(
            string=html_bytes.decode("utf-8"),
            base_url=None,
            url_fetcher=blocked_url_fetcher,
        ).write_pdf()
        if not isinstance(pdf_bytes, (bytes, bytearray)) or not bytes(pdf_bytes).startswith(b"%PDF"):
            raise ValueError("WeasyPrint returned invalid PDF bytes")
        if len(pdf_bytes) > MAX_REPORT_BYTES:
            raise ValueError(f"PDF report exceeds maximum size of {MAX_REPORT_BYTES} bytes")
        return bytes(pdf_bytes), "weasyprint"
    except (ImportError, OSError):
        pdf_bytes = _render_builtin_pdf(snapshot)
        if len(pdf_bytes) > MAX_REPORT_BYTES:
            raise ValueError(f"PDF report exceeds maximum size of {MAX_REPORT_BYTES} bytes")
        return pdf_bytes, "builtin_pdf_fallback"
