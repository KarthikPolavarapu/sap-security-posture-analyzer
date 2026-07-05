"""HTML and PDF report generator — standalone reports with CSS-based visuals."""

from __future__ import annotations

import html as html_mod
from collections import Counter
from datetime import datetime, timezone

from sap_security_analyzer.compliance.loader import ComplianceRegistry
from sap_security_analyzer.model.finding import Finding
from sap_security_analyzer.model.finding_group import FindingGroup
from sap_security_analyzer.model.scan import Scan

SEVERITY_COLORS = {
    "critical": "#dc3545",
    "high": "#fd7e14",
    "medium": "#ffc107",
    "low": "#28a745",
    "info": "#6c757d",
}

CATEGORY_LABELS = {
    "user_security": "User Security",
    "sod": "SoD Conflicts",
    "critical_access": "Critical Access",
    "role_design": "Role Design",
    "system_config": "System Config",
}


def _esc(text: str) -> str:
    return html_mod.escape(str(text)) if text else ""


def _build_severity_bars(severity_counts: dict[str, int], total: int) -> str:
    """CSS-only horizontal severity bars (no JS needed)."""
    if total == 0:
        return '<p style="color:#8b949e">No findings</p>'

    bars = ""
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = severity_counts.get(sev, 0)
        if count == 0:
            continue
        pct = count / total * 100
        color = SEVERITY_COLORS[sev]
        bars += f"""
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">
            <span style="width:70px;font-size:0.75rem;text-transform:uppercase;color:{color};font-weight:700">{sev}</span>
            <div style="flex:1;background:#21262d;border-radius:4px;height:20px;overflow:hidden">
                <div style="width:{pct:.1f}%;background:{color};height:100%;border-radius:4px;min-width:2px"></div>
            </div>
            <span style="width:50px;text-align:right;font-weight:600">{count}</span>
        </div>"""
    return bars


def _build_category_bars(category_counts: dict[str, int]) -> str:
    """CSS-only horizontal category bars."""
    if not category_counts:
        return '<p style="color:#8b949e">No findings</p>'

    max_val = max(category_counts.values()) if category_counts else 1
    bars = ""
    for cat, count in category_counts.items():
        pct = count / max_val * 100
        label = CATEGORY_LABELS.get(cat, cat)
        bars += f"""
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">
            <span style="width:110px;font-size:0.75rem;color:#8b949e">{_esc(label)}</span>
            <div style="flex:1;background:#21262d;border-radius:4px;height:20px;overflow:hidden">
                <div style="width:{pct:.1f}%;background:#58a6ff;height:100%;border-radius:4px;min-width:2px"></div>
            </div>
            <span style="width:40px;text-align:right;font-weight:600">{count}</span>
        </div>"""
    return bars


def generate_html_report(
    scan: Scan,
    findings: list[Finding],
    groups: list[FindingGroup],
    compliance_registry: ComplianceRegistry,
) -> str:
    """Generate a standalone HTML report (PDF-ready, no JavaScript)."""
    severity_counts = Counter(f.severity.value for f in findings)
    category_counts = Counter(f.category for f in findings)
    total = len(findings)

    severity_bars = _build_severity_bars(severity_counts, total)
    category_bars = _build_category_bars(category_counts)

    # Findings table
    findings_rows = ""
    for g in groups:
        sev = g.severity.value
        findings_rows += f"""
        <tr>
            <td><span class="badge badge-{sev}">{sev.upper()}</span></td>
            <td><strong>{_esc(g.rule_id)}</strong></td>
            <td>{_esc(g.rule_title)}</td>
            <td>{_esc(CATEGORY_LABELS.get(g.category, g.category))}</td>
            <td style="text-align:center">{g.total_count}</td>
            <td>{_esc(g.remediation_summary)}</td>
        </tr>"""

    # Detailed findings per rule group
    detail_sections = ""
    for g in groups:
        sev = g.severity.value
        color = SEVERITY_COLORS.get(sev, "#6c757d")
        rule_findings = [f for f in findings if f.rule_id == g.rule_id]

        detail_sections += f"""
        <div class="rule-section">
            <h3 style="border-left:4px solid {color};padding-left:10px;margin:1.5rem 0 0.5rem">
                <span class="badge badge-{sev}">{sev.upper()}</span>
                {_esc(g.rule_id)} — {_esc(g.rule_title)}
                <span style="color:#8b949e;font-weight:400">({g.total_count} findings)</span>
            </h3>
            <p style="color:#8b949e;margin-bottom:0.5rem"><strong>Remediation:</strong> {_esc(g.remediation_summary)}</p>
            <table>
                <thead><tr><th>Entity</th><th>Type</th><th>Finding</th></tr></thead>
                <tbody>"""

        for f in rule_findings[:30]:
            detail_sections += f"""
                <tr>
                    <td><strong>{_esc(f.subject.entity_id)}</strong></td>
                    <td>{_esc(f.subject.entity_type)}</td>
                    <td>{_esc(f.title)}</td>
                </tr>"""

        if len(rule_findings) > 30:
            detail_sections += f'<tr><td colspan="3" style="color:#8b949e;text-align:center">... and {len(rule_findings) - 30} more</td></tr>'

        detail_sections += "</tbody></table></div>"

    # Compliance
    compliance_sections = ""
    for fw_id in compliance_registry.all_enabled_frameworks():
        catalog = compliance_registry.get_catalog(fw_id)
        if not catalog:
            continue

        control_findings: dict[str, list] = {}
        for f in findings:
            for c in f.compliance.controls:
                if c.framework == fw_id:
                    control_findings.setdefault(c.control_id, []).append(f)

        applicable = catalog.applicable_controls
        pass_count = fail_count = untested_count = 0
        ctrl_rows = ""

        for ctrl in applicable:
            cfs = control_findings.get(ctrl.id, [])
            if not cfs:
                if ctrl.id in control_findings:
                    status, status_color = "PASS", "#28a745"
                    pass_count += 1
                else:
                    status, status_color = "UNTESTED", "#8b949e"
                    untested_count += 1
            else:
                open_f = [x for x in cfs if x.lifecycle.state.value in ("open", "acknowledged", "in_progress")]
                if open_f:
                    status, status_color = "FAIL", "#dc3545"
                    fail_count += 1
                else:
                    status, status_color = "PASS", "#28a745"
                    pass_count += 1

            ctrl_rows += f"""
            <tr>
                <td><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:{status_color};margin-right:6px"></span>{status}</td>
                <td>{_esc(ctrl.id)}</td>
                <td>{_esc(ctrl.name)}</td>
                <td style="text-align:center">{len(cfs)}</td>
            </tr>"""

        mapped = pass_count + fail_count
        score = (pass_count / mapped * 100) if mapped > 0 else 0

        compliance_sections += f"""
        <div class="compliance-block">
            <h3>{_esc(catalog.name)} v{_esc(catalog.version)}</h3>
            <div style="display:flex;gap:2rem;margin:0.5rem 0 1rem">
                <div><span style="font-size:1.5rem;font-weight:700;color:{'#28a745' if score >= 80 else '#ffc107' if score >= 50 else '#dc3545'}">{score:.0f}%</span> <span style="color:#8b949e;font-size:0.8rem">score</span></div>
                <div><span style="font-size:1.2rem;font-weight:600">{pass_count}</span> <span style="color:#8b949e;font-size:0.8rem">pass</span></div>
                <div><span style="font-size:1.2rem;font-weight:600;color:#dc3545">{fail_count}</span> <span style="color:#8b949e;font-size:0.8rem">fail</span></div>
                <div><span style="font-size:1.2rem;font-weight:600;color:#8b949e">{untested_count}</span> <span style="color:#8b949e;font-size:0.8rem">untested</span></div>
            </div>
            <table>
                <thead><tr><th>Status</th><th>Control</th><th>Name</th><th>Findings</th></tr></thead>
                <tbody>{ctrl_rows}</tbody>
            </table>
        </div>"""

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    report_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>SAP Security Posture Report</title>
    <style>
        @page {{ size: A4 landscape; margin: 1.5cm; }}
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', sans-serif;
               background: #0d1117; color: #c9d1d9; padding: 2rem; font-size: 0.85rem; line-height: 1.5; }}
        .container {{ max-width: 1400px; margin: 0 auto; }}
        h1 {{ color: #58a6ff; font-size: 1.8rem; margin-bottom: 0.3rem; }}
        h2 {{ color: #58a6ff; margin: 2rem 0 1rem; border-bottom: 1px solid #30363d; padding-bottom: 0.5rem; font-size: 1.3rem; }}
        h3 {{ color: #c9d1d9; font-size: 1rem; }}
        .meta {{ color: #8b949e; margin-bottom: 1.5rem; font-size: 0.8rem; }}
        .summary-cards {{ display: flex; gap: 1rem; margin: 1.5rem 0; }}
        .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 1.2rem; text-align: center; flex: 1; }}
        .card .number {{ font-size: 2rem; font-weight: 700; }}
        .card .label {{ color: #8b949e; font-size: 0.8rem; margin-top: 0.3rem; }}
        .card.critical .number {{ color: #dc3545; }}
        .card.high .number {{ color: #fd7e14; }}
        .card.medium .number {{ color: #ffc107; }}
        .card.low .number {{ color: #28a745; }}
        .charts {{ display: flex; gap: 2rem; margin: 1.5rem 0; }}
        .chart-box {{ flex: 1; background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 1rem; }}
        .chart-box h4 {{ color: #8b949e; font-size: 0.8rem; margin-bottom: 0.8rem; font-weight: 600; }}
        table {{ width: 100%; border-collapse: collapse; background: #161b22; border: 1px solid #30363d; border-radius: 6px; overflow: hidden; margin-bottom: 1rem; font-size: 0.8rem; }}
        th {{ background: #21262d; color: #58a6ff; padding: 0.6rem 0.8rem; text-align: left; font-weight: 600; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.03em; }}
        td {{ padding: 0.5rem 0.8rem; border-top: 1px solid #30363d; }}
        .badge {{ padding: 0.15rem 0.4rem; border-radius: 3px; font-size: 0.65rem; font-weight: 700; text-transform: uppercase; }}
        .badge-critical {{ background: #dc3545; color: white; }}
        .badge-high {{ background: #fd7e14; color: white; }}
        .badge-medium {{ background: #ffc107; color: #000; }}
        .badge-low {{ background: #28a745; color: white; }}
        .badge-info {{ background: #6c757d; color: white; }}
        .rule-section {{ page-break-inside: avoid; }}
        .compliance-block {{ page-break-inside: avoid; margin-bottom: 1.5rem; }}
        .footer {{ margin-top: 2rem; padding-top: 1rem; border-top: 1px solid #30363d; color: #8b949e; font-size: 0.75rem; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>SAP Security Posture Report</h1>
        <p class="meta">
            Scan ID: {scan.scan_id} &nbsp;|&nbsp;
            Generated: {now} &nbsp;|&nbsp;
            Status: {scan.status.value.upper()} &nbsp;|&nbsp;
            Source: {_esc(scan.source_label) or 'N/A'}
        </p>

        <div class="summary-cards">
            <div class="card"><div class="number">{total}</div><div class="label">Total Findings</div></div>
            <div class="card critical"><div class="number">{severity_counts.get('critical', 0)}</div><div class="label">Critical</div></div>
            <div class="card high"><div class="number">{severity_counts.get('high', 0)}</div><div class="label">High</div></div>
            <div class="card medium"><div class="number">{severity_counts.get('medium', 0)}</div><div class="label">Medium</div></div>
            <div class="card low"><div class="number">{severity_counts.get('low', 0) + severity_counts.get('info', 0)}</div><div class="label">Low / Info</div></div>
        </div>

        <div class="charts">
            <div class="chart-box">
                <h4>Findings by Severity</h4>
                {severity_bars}
            </div>
            <div class="chart-box">
                <h4>Findings by Category</h4>
                {category_bars}
            </div>
        </div>

        <h2>Findings Summary</h2>
        <table>
            <thead>
                <tr><th>Severity</th><th>Rule ID</th><th>Title</th><th>Category</th><th>Count</th><th>Remediation</th></tr>
            </thead>
            <tbody>{findings_rows}</tbody>
        </table>

        <h2>Detailed Findings</h2>
        {detail_sections}

        <h2>Compliance Coverage</h2>
        {compliance_sections}

        <div class="footer">
            <p>Generated by SAP Security Posture Analyzer v1.0.0 &nbsp;|&nbsp; Findings schema v1.0</p>
        </div>
    </div>
</body>
</html>"""
    return report_html


def generate_pdf_report(
    scan: Scan,
    findings: list[Finding],
    groups: list[FindingGroup],
    compliance_registry: ComplianceRegistry,
) -> bytes:
    """Generate a PDF report using WeasyPrint."""
    import weasyprint

    html_content = generate_html_report(scan, findings, groups, compliance_registry)
    pdf_bytes = weasyprint.HTML(string=html_content).write_pdf()
    return pdf_bytes
