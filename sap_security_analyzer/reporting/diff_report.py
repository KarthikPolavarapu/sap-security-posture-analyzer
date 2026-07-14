"""Finding-set comparison for security drift and remediation verification."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sap_security_analyzer.model.finding_identity import (
    finding_fingerprint_from_dict as finding_fingerprint,
)


def _summary_item(finding: dict[str, Any]) -> dict[str, Any]:
    subject = finding.get("subject", {}) or {}
    risk = finding.get("risk", {}) or {}
    return {
        "fingerprint": finding_fingerprint(finding),
        "rule_id": finding.get("rule_id"),
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "risk_score": risk.get("score", finding.get("severity_score")),
        "entity_type": subject.get("entity_type"),
        "entity_id": subject.get("entity_id"),
    }


def compare_scan_documents(baseline: dict, current: dict) -> dict[str, Any]:
    """Compare two CLI JSON scan documents."""
    baseline_findings = baseline.get("findings", []) or []
    current_findings = current.get("findings", []) or []

    baseline_map = {finding_fingerprint(f): f for f in baseline_findings}
    current_map = {finding_fingerprint(f): f for f in current_findings}

    baseline_keys = set(baseline_map)
    current_keys = set(current_map)
    new_keys = current_keys - baseline_keys
    resolved_keys = baseline_keys - current_keys
    persistent_keys = baseline_keys & current_keys

    severity_changed = []
    for key in sorted(persistent_keys):
        before = baseline_map[key]
        after = current_map[key]
        if before.get("severity") != after.get("severity"):
            severity_changed.append({
                "fingerprint": key,
                "rule_id": after.get("rule_id"),
                "entity_id": (after.get("subject", {}) or {}).get("entity_id"),
                "from": before.get("severity"),
                "to": after.get("severity"),
            })

    new_items = [_summary_item(current_map[k]) for k in new_keys]
    resolved_items = [_summary_item(baseline_map[k]) for k in resolved_keys]
    persistent_items = [_summary_item(current_map[k]) for k in persistent_keys]

    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    sorter = lambda item: (
        severity_rank.get(str(item.get("severity")), -1),
        float(item.get("risk_score") or 0),
        str(item.get("rule_id") or ""),
    )
    new_items.sort(key=sorter, reverse=True)
    resolved_items.sort(key=sorter, reverse=True)
    persistent_items.sort(key=sorter, reverse=True)

    return {
        "baseline_scan_id": baseline.get("scan_id"),
        "current_scan_id": current.get("scan_id"),
        "summary": {
            "baseline_findings": len(baseline_findings),
            "current_findings": len(current_findings),
            "new": len(new_items),
            "resolved": len(resolved_items),
            "persistent": len(persistent_items),
            "severity_changed": len(severity_changed),
            "net_change": len(current_findings) - len(baseline_findings),
        },
        "new_findings": new_items,
        "resolved_findings": resolved_items,
        "persistent_findings": persistent_items,
        "severity_changes": severity_changed,
    }


def load_scan_document(path: Path | str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError(f"Not a valid SAP analyzer JSON report: {path}")
    return data


def render_markdown_diff(diff: dict[str, Any]) -> str:
    """Render a concise remediation/drift report in Markdown."""
    summary = diff["summary"]
    lines = [
        "# SAP Security Drift Report",
        "",
        f"- Baseline scan: `{diff.get('baseline_scan_id') or 'unknown'}`",
        f"- Current scan: `{diff.get('current_scan_id') or 'unknown'}`",
        f"- New findings: **{summary['new']}**",
        f"- Resolved findings: **{summary['resolved']}**",
        f"- Persistent findings: **{summary['persistent']}**",
        f"- Net change: **{summary['net_change']:+d}**",
        "",
    ]

    for heading, key in (("New Findings", "new_findings"), ("Resolved Findings", "resolved_findings")):
        lines.extend([f"## {heading}", ""])
        items = diff.get(key, [])
        if not items:
            lines.append("None.")
        else:
            for item in items:
                lines.append(
                    f"- **{str(item.get('severity', '')).upper()}** "
                    f"`{item.get('rule_id')}` — {item.get('entity_type')}:"
                    f"`{item.get('entity_id')}` — {item.get('title')}"
                )
        lines.append("")

    return "\n".join(lines)
