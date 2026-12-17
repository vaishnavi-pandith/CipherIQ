"""Deterministic JSON, escaped HTML, and SSRF-safe PDF report renderers (REP-01)."""

from html import escape
import json
from typing import Any

MAX_REPORT_BYTES = 10 * 1024 * 1024  # 10 MiB safety ceiling


def _esc(value: Any) -> str:
    if value is None:
        return "Unknown"
    return escape(str(value), quote=True)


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
    """Render an escaped, self-contained HTML5 forensic report from the immutable snapshot."""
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

    capture_rows = "".join(
        f"<tr><td>{_esc(c.get('filename'))}</td>"
        f"<td><code>{_esc(c.get('sha256'))}</code></td>"
        f"<td>{_esc(c.get('size_bytes'))}</td>"
        f"<td>{_esc(c.get('status'))}</td>"
        f"<td>{_esc(c.get('visibility'))}</td></tr>"
        for c in captures
    ) or '<tr><td colspan="5">No captures recorded for this scope.</td></tr>'

    session_rows = "".join(
        f"<tr><td><code>{_esc(s.get('stream_id'))}</code></td>"
        f"<td>{_esc(s.get('protocol'))}</td>"
        f"<td>{_esc(s.get('tls_version'))}</td>"
        f"<td>{_esc(s.get('cipher_suite'))}</td>"
        f"<td>{_esc(s.get('negotiated_group'))}</td>"
        f"<td>{_esc(s.get('visibility'))}</td>"
        f"<td>{_esc(', '.join(s.get('unknown_fields') or []) or 'None')}</td></tr>"
        for s in sessions
    ) or '<tr><td colspan="7">No sessions observed.</td></tr>'

    finding_rows = "".join(
        f"<tr><td><code>{_esc(f.get('rule_id'))}</code></td>"
        f"<td>{_esc(f.get('severity'))}</td>"
        f"<td>{_esc(f.get('status'))}</td>"
        f"<td>{_esc(f.get('visibility'))}</td>"
        f"<td><code>{_esc(', '.join(f.get('evidence_ids') or []))}</code></td>"
        f"<td>{_esc(f.get('unknown_reason') or 'Observed')}</td></tr>"
        for f in findings
    ) or '<tr><td colspan="6">No findings recorded.</td></tr>'

    dim_rows = "".join(
        f"<tr><td>{_esc(d.get('dimension'))}</td>"
        f"<td>{_esc(d.get('score') if d.get('score') is not None else 'Unknown')}</td>"
        f"<td>{_esc(d.get('status'))}</td>"
        f"<td>{_esc(d.get('coverage_ratio'))}</td>"
        f"<td>{_esc(', '.join(d.get('unknown_fields') or []) or 'None')}</td></tr>"
        for d in (after_posture.get("dimensions") or [])
    ) or '<tr><td colspan="5">No posture dimensions evaluated yet (status: unknown).</td></tr>'

    verification_rows = "".join(
        f"<tr><td><code>{_esc(v.get('id'))}</code></td>"
        f"<td>{_esc(v.get('verdict'))}</td>"
        f"<td>{_esc(v.get('verifier_actor'))}</td>"
        f"<td><code>{_esc(', '.join(v.get('evidence_ids') or []))}</code></td></tr>"
        for v in verifications
    ) or '<tr><td colspan="4">No verification records yet.</td></tr>'

    residual_items = "".join(
        f"<li><strong>{_esc(r.get('rule_id'))}</strong> ({_esc(r.get('severity'))}, {_esc(r.get('status'))}): {_esc(r.get('reason'))}</li>"
        for r in residual
    ) or "<li>No open classical transport or observability residual risks recorded.</li>"

    standards_rows = "".join(
        f"<tr><td><strong>{_esc(st.get('standard'))}</strong><br/><small>{_esc(st.get('section'))}</small></td>"
        f"<td>{_esc(st.get('status'))}</td>"
        f"<td><code>{_esc(', '.join(st.get('finding_ids') or []) or 'None')}</code></td>"
        f"<td>{_esc(st.get('missing_evidence') or st.get('note'))}<br/><small>{_esc(st.get('attestation_disclaimer'))}</small></td></tr>"
        for st in standards
    )

    manifest_rows = "".join(
        f"<tr><td><code>{_esc(m.get('evidence_id'))}</code></td>"
        f"<td>{_esc(m.get('artifact_type'))}</td>"
        f"<td><code>{_esc(m.get('sha256'))}</code></td>"
        f"<td>{_esc(m.get('size_bytes'))}</td>"
        f"<td><code>{_esc(m.get('storage_locator'))}</code></td>"
        f"<td>{_esc(m.get('actor'))}</td></tr>"
        for m in manifest
    ) or '<tr><td colspan="6">No evidence artifacts recorded.</td></tr>'

    limitation_items = "".join(f"<li>{_esc(lim)}</li>" for lim in limitations)

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{_esc(snapshot.get('title'))}</title>
  <style>
    body {{ font-family: Arial, Helvetica, sans-serif; color: #0b1a33; margin: 28px; line-height: 1.45; }}
    h1, h2 {{ color: #003b99; border-bottom: 1px solid #d5e3f8; padding-bottom: 4px; }}
    .meta {{ background: #f5f8ff; border: 1px solid #d5e3f8; padding: 12px; border-radius: 6px; margin-bottom: 16px; }}
    table {{ width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 12px; }}
    th, td {{ border: 1px solid #cbd8ec; padding: 6px 8px; text-align: left; vertical-align: top; }}
    th {{ background: #eef4ff; color: #0b1a33; }}
    code {{ font-family: Consolas, monospace; font-size: 11px; word-break: break-all; }}
  </style>
</head>
<body>
  <h1>{_esc(snapshot.get('title'))}</h1>
  <div class="meta">
    <p><strong>Tenant:</strong> {_esc(tenant.get('name'))} (<code>{_esc(tenant.get('id'))}</code>) |
       <strong>Scope:</strong> {_esc(scope.get('name'))} (<code>{_esc(scope.get('id'))}</code>)</p>
    <p><strong>Snapshot Label:</strong> {_esc(snapshot.get('snapshot_label') or 'Standard Snapshot')} |
       <strong>Mode:</strong> {_esc(snapshot.get('execution_mode'))} |
       <strong>Generated At:</strong> {_esc(snapshot.get('generated_at'))}</p>
    <p><strong>Software Version:</strong> {_esc(versions.get('software_version'))} |
       <strong>Rules Version:</strong> {_esc(versions.get('rules_version'))} |
       <strong>Weights:</strong> {_esc(versions.get('risk_weights_version'))} |
       <strong>Knowledge:</strong> {_esc(versions.get('knowledge_base_version'))}</p>
    <p><strong>Posture Summary:</strong> Before={_esc(before_posture.get('overall_status'))} (coverage={_esc(before_posture.get('coverage_ratio'))})
       &rarr; After={_esc(after_posture.get('overall_status'))} (coverage={_esc(after_posture.get('coverage_ratio'))})</p>
  </div>

  <h2>1. Dimension Risk Posture &amp; Coverage</h2>
  <table>
    <thead><tr><th>Dimension</th><th>Score</th><th>Status</th><th>Coverage</th><th>Unknown Fields</th></tr></thead>
    <tbody>{dim_rows}</tbody>
  </table>

  <h2>2. Authorized Captures &amp; Observed Sessions</h2>
  <table>
    <thead><tr><th>Filename</th><th>SHA-256</th><th>Size (bytes)</th><th>Status</th><th>Visibility</th></tr></thead>
    <tbody>{capture_rows}</tbody>
  </table>
  <table>
    <thead><tr><th>Stream</th><th>Protocol</th><th>TLS Version</th><th>Cipher Suite</th><th>Negotiated Group</th><th>Visibility</th><th>Unknowns</th></tr></thead>
    <tbody>{session_rows}</tbody>
  </table>

  <h2>3. Findings &amp; Residual Risks</h2>
  <table>
    <thead><tr><th>Rule</th><th>Severity</th><th>Status</th><th>Visibility</th><th>Evidence IDs</th><th>Observation / Unknown Reason</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>
  <ul>{residual_items}</ul>

  <h2>4. Independent Verification</h2>
  <table>
    <thead><tr><th>Verification ID</th><th>Verdict</th><th>Verifier Actor</th><th>Evidence IDs</th></tr></thead>
    <tbody>{verification_rows}</tbody>
  </table>

  <h2>5. Standards Mappings (Non-Certification Engineering Reference)</h2>
  <table>
    <thead><tr><th>Standard &amp; Section</th><th>Status</th><th>Findings</th><th>Notes &amp; Disclaimer</th></tr></thead>
    <tbody>{standards_rows}</tbody>
  </table>

  <h2>6. SHA-256 Evidence Manifest</h2>
  <table>
    <thead><tr><th>Evidence ID</th><th>Type</th><th>SHA-256</th><th>Size</th><th>Storage Locator</th><th>Actor</th></tr></thead>
    <tbody>{manifest_rows}</tbody>
  </table>

  <h2>7. Scope &amp; Observability Limitations</h2>
  <ul>{limitation_items}</ul>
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
