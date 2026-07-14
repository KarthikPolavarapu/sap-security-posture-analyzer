from __future__ import annotations

from datetime import datetime, timezone

import pytest

from sap_security_analyzer.model.enums import Severity
from sap_security_analyzer.model.finding import Evidence, Finding, Provenance, Subject
from sap_security_analyzer.risk.scoring import assess_finding, build_scan_risk_summary


def make_finding(
    severity: Severity,
    *,
    rule_id: str = "TEST-001",
    category: str = "user_security",
    tags: tuple[str, ...] = (),
    facts: dict | None = None,
    severity_score: float | None = None,
    entity_id: str = "USER1",
) -> Finding:
    evidence_facts = dict(facts or {})
    if severity_score is not None:
        evidence_facts["severity_score"] = severity_score
    now = datetime.now(timezone.utc)
    return Finding(
        finding_id=f"finding-{rule_id}-{entity_id}",
        rule_id=rule_id,
        rule_version="1.0.0",
        title="Test finding",
        description="Test description",
        severity=severity,
        category=category,
        tags=tags,
        subject=Subject(entity_type="user", entity_id=entity_id),
        evidence=Evidence(source_tables=("USR02",), facts=evidence_facts, snapshot_ts=now),
        provenance=Provenance(
            scan_id="scan-1",
            analyzer_id="test",
            analyzer_version="1.0.0",
            created_at=now,
            input_fingerprint="sha256:test",
        ),
    )


@pytest.mark.parametrize(
    ("severity", "expected_score", "priority"),
    [
        (Severity.CRITICAL, 92.0, "P0"),
        (Severity.HIGH, 78.0, "P1"),
        (Severity.MEDIUM, 58.0, "P2"),
        (Severity.LOW, 32.0, "P3"),
        (Severity.INFO, 12.0, "P4"),
    ],
)
def test_default_risk_by_severity(severity, expected_score, priority):
    risk = assess_finding(make_finding(severity))
    assert risk.score == expected_score
    assert risk.priority == priority
    assert risk.confidence == 0.9


@pytest.mark.parametrize(
    ("configured", "expected"),
    [(0.0, 0.0), (5.5, 55.0), (9.8, 98.0), (12.0, 100.0)],
)
def test_configured_severity_score_is_scaled_and_bounded(configured, expected):
    finding = make_finding(Severity.LOW, severity_score=configured)
    assert assess_finding(finding).score == expected


def test_contextual_bonuses_are_explainable_and_bounded():
    finding = make_finding(
        Severity.CRITICAL,
        tags=("default_account", "initial_access", "super_user"),
        facts={"lock_status": "UNLOCKED", "account_type": "A", "tcode": "SU01"},
    )
    risk = assess_finding(finding)
    assert risk.score == 100.0
    assert risk.priority == "P0"
    assert any("Default account" in factor for factor in risk.factors)
    assert any("unlocked" in factor for factor in risk.factors)
    assert any("SU01" in factor for factor in risk.factors)


def test_large_blast_radius_increases_risk():
    baseline = assess_finding(make_finding(Severity.LOW)).score
    expanded = assess_finding(
        make_finding(Severity.LOW, facts={"assignment_count": 55})
    ).score
    assert expanded == baseline + 4.0


def test_empty_scan_has_strong_posture():
    summary = build_scan_risk_summary([], total_rules=30)
    assert summary["posture_score"] == 100.0
    assert summary["posture_band"] == "strong"
    assert summary["failed_rules"] == 0


def test_scan_summary_uses_unique_failed_rules_and_top_entities():
    findings = [
        make_finding(Severity.CRITICAL, rule_id="R1", entity_id="U1"),
        make_finding(Severity.HIGH, rule_id="R1", entity_id="U2"),
        make_finding(Severity.MEDIUM, rule_id="R2", entity_id="U1"),
    ]
    for finding in findings:
        finding.risk = assess_finding(finding)

    summary = build_scan_risk_summary(findings, total_rules=10)
    assert summary["failed_rules"] == 2
    assert summary["total_rules"] == 10
    assert summary["maximum_risk"] == 92.0
    assert summary["priority_counts"]["P0"] == 1
    assert summary["top_entities"][0]["entity_id"] == "U1"
    assert 0 <= summary["posture_score"] <= 100
