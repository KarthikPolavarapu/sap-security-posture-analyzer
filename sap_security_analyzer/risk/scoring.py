"""Deterministic contextual risk scoring for SAP security findings.

The rule severity remains the source-of-truth classification.  This module adds
an operational priority score (0-100) by combining that severity with evidence
about exposure, privilege, fraud potential, and account state.  The calculation
is intentionally transparent so an auditor can explain every point added.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Iterable

from sap_security_analyzer.model.enums import Severity
from sap_security_analyzer.model.finding import Finding, RiskAssessment

_SEVERITY_BASE = {
    Severity.CRITICAL: 92.0,
    Severity.HIGH: 78.0,
    Severity.MEDIUM: 58.0,
    Severity.LOW: 32.0,
    Severity.INFO: 12.0,
}

_TAG_BONUSES = {
    "initial_access": (5.0, "Initial-access exposure"),
    "default_account": (6.0, "Default account exposure"),
    "super_user": (5.0, "Super-user privileges"),
    "fraud_risk": (6.0, "Direct fraud-enablement risk"),
    "critical_access": (3.0, "Critical SAP access"),
    "privileged_transaction": (3.0, "Privileged transaction access"),
    "wildcard": (4.0, "Wildcard authorization scope"),
}

_HIGH_IMPACT_TCODES = {
    "SU01", "PFCG", "SE38", "SA38", "SM49", "SM59", "STMS", "SM19",
    "F110", "SE16", "SE16N",
}


def _priority(score: float) -> tuple[str, str]:
    if score >= 90:
        return "P0", "critical"
    if score >= 75:
        return "P1", "high"
    if score >= 55:
        return "P2", "medium"
    if score >= 30:
        return "P3", "low"
    return "P4", "informational"


def assess_finding(finding: Finding) -> RiskAssessment:
    """Calculate a transparent contextual risk assessment for one finding."""
    configured_score = finding.severity_score
    base = (
        max(0.0, min(float(configured_score) * 10.0, 100.0))
        if configured_score is not None
        else _SEVERITY_BASE[finding.severity]
    )

    score = base
    factors: list[str] = [f"Base {finding.severity.value} severity: {base:.1f}"]
    tags = {tag.lower() for tag in finding.tags}
    facts = finding.evidence.facts or {}

    for tag, (bonus, label) in _TAG_BONUSES.items():
        if tag in tags:
            score += bonus
            factors.append(f"+{bonus:.0f} {label}")

    if finding.category == "sod":
        score += 3.0
        factors.append("+3 Segregation-of-duties conflict")
    elif finding.category == "critical_access":
        score += 2.0
        factors.append("+2 Privileged-access category")

    lock_status = str(facts.get("lock_status", "")).upper()
    if lock_status == "UNLOCKED":
        score += 4.0
        factors.append("+4 Account is currently unlocked")

    account_type = str(facts.get("account_type", "")).upper()
    if account_type in {"A", "DIALOG"} and (
        "service_account" in tags or "default_account" in tags
    ):
        score += 3.0
        factors.append("+3 Interactive logon increases exploitability")

    tcode = str(facts.get("tcode", "")).upper()
    if tcode in _HIGH_IMPACT_TCODES:
        score += 3.0
        factors.append(f"+3 High-impact transaction {tcode}")

    assignment_count = facts.get("assignment_count") or facts.get("user_count")
    try:
        assignment_count_int = int(assignment_count)
    except (TypeError, ValueError):
        assignment_count_int = 0
    if assignment_count_int >= 50:
        score += 4.0
        factors.append("+4 Large blast radius (50+ assignments)")
    elif assignment_count_int >= 20:
        score += 2.0
        factors.append("+2 Elevated blast radius (20+ assignments)")

    score = round(min(score, 100.0), 1)
    priority, band = _priority(score)

    evidence_quality = 0.70
    if finding.evidence.source_tables:
        evidence_quality += 0.15
    if facts:
        evidence_quality += 0.10
    if finding.provenance.input_fingerprint:
        evidence_quality += 0.05

    return RiskAssessment(
        score=score,
        priority=priority,
        band=band,
        confidence=round(min(evidence_quality, 1.0), 2),
        factors=tuple(factors),
    )


def enrich_findings_with_risk(findings: Iterable[Finding]) -> list[Finding]:
    """Attach risk assessments to findings and return them as a list."""
    enriched = list(findings)
    for finding in enriched:
        finding.risk = assess_finding(finding)
    return enriched


def build_scan_risk_summary(
    findings: Iterable[Finding],
    total_rules: int,
) -> dict:
    """Build an executive risk summary and a 0-100 defensive posture score.

    The posture score combines control-failure breadth with the highest observed
    contextual risk.  It is not presented as a compliance certification score.
    """
    findings_list = list(findings)
    if not findings_list:
        return {
            "posture_score": 100.0,
            "posture_band": "strong",
            "failed_rules": 0,
            "total_rules": total_rules,
            "priority_counts": {},
            "risk_band_counts": {},
            "top_risks": [],
            "top_entities": [],
        }

    for finding in findings_list:
        if finding.risk.score <= 0:
            finding.risk = assess_finding(finding)

    rule_max: dict[str, float] = {}
    for finding in findings_list:
        rule_max[finding.rule_id] = max(
            rule_max.get(finding.rule_id, 0.0), finding.risk.score
        )

    failed_rules = len(rule_max)
    denominator = max(total_rules, failed_rules, 1)
    breadth = failed_rules / denominator
    average_rule_risk = sum(rule_max.values()) / max(failed_rules, 1)
    top_risk = max(rule_max.values())

    exposure_penalty = average_rule_risk * breadth
    criticality_penalty = top_risk * 0.35
    total_penalty = min(100.0, (0.65 * exposure_penalty) + criticality_penalty)
    posture_score = round(max(0.0, 100.0 - total_penalty), 1)

    if posture_score < 25:
        posture_band = "critical"
    elif posture_score < 50:
        posture_band = "high risk"
    elif posture_score < 75:
        posture_band = "needs improvement"
    else:
        posture_band = "strong"

    priority_counts = Counter(f.risk.priority for f in findings_list)
    band_counts = Counter(f.risk.band for f in findings_list)

    top_findings = sorted(
        findings_list,
        key=lambda f: (f.risk.score, f.severity.sort_order, f.rule_id),
        reverse=True,
    )[:10]

    entity_scores: dict[tuple[str, str], list[float]] = defaultdict(list)
    entity_rules: dict[tuple[str, str], set[str]] = defaultdict(set)
    for finding in findings_list:
        key = (finding.subject.entity_type, finding.subject.entity_id)
        entity_scores[key].append(finding.risk.score)
        entity_rules[key].add(finding.rule_id)

    entity_rows = []
    for (entity_type, entity_id), scores in entity_scores.items():
        scores.sort(reverse=True)
        # Concentration rewards multiple independent high-risk findings without
        # allowing a noisy entity to exceed 100.
        concentration = min(100.0, scores[0] + sum(scores[1:5]) * 0.08)
        entity_rows.append({
            "entity_type": entity_type,
            "entity_id": entity_id,
            "risk_score": round(concentration, 1),
            "finding_count": len(scores),
            "rule_count": len(entity_rules[(entity_type, entity_id)]),
        })
    entity_rows.sort(key=lambda row: row["risk_score"], reverse=True)

    return {
        "posture_score": posture_score,
        "posture_band": posture_band,
        "failed_rules": failed_rules,
        "total_rules": total_rules,
        "failure_breadth_percent": round(breadth * 100.0, 1),
        "average_failed_rule_risk": round(average_rule_risk, 1),
        "maximum_risk": round(top_risk, 1),
        "priority_counts": dict(priority_counts),
        "risk_band_counts": dict(band_counts),
        "top_risks": [
            {
                "finding_id": f.finding_id,
                "rule_id": f.rule_id,
                "title": f.title,
                "entity_type": f.subject.entity_type,
                "entity_id": f.subject.entity_id,
                "score": f.risk.score,
                "priority": f.risk.priority,
            }
            for f in top_findings
        ],
        "top_entities": entity_rows[:10],
    }
