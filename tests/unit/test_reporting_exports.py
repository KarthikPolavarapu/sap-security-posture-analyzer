from __future__ import annotations

from datetime import datetime, timezone

from sap_security_analyzer.model.enums import Severity
from sap_security_analyzer.model.finding import Evidence, Finding, RiskAssessment, Subject
from sap_security_analyzer.reporting.diff_report import (
    compare_scan_documents,
    finding_fingerprint,
    render_markdown_diff,
)
from sap_security_analyzer.reporting.sarif_report import generate_sarif_report


def finding_dict(rule_id="R1", entity_id="U1", severity="high", facts=None):
    return {
        "finding_id": f"{rule_id}-{entity_id}",
        "rule_id": rule_id,
        "title": f"{rule_id} title",
        "severity": severity,
        "subject": {"entity_type": "user", "entity_id": entity_id},
        "evidence": {"facts": facts or {"tcode": "SU01"}},
        "risk": {"score": 80.0},
    }


def finding_obj(rule_id="R1", entity_id="U1", severity=Severity.HIGH):
    return Finding(
        finding_id=f"{rule_id}-{entity_id}",
        rule_id=rule_id,
        rule_version="1.0.0",
        title="Privileged access",
        description="A test finding",
        severity=severity,
        category="critical_access",
        tags=("critical_access",),
        subject=Subject(entity_type="user", entity_id=entity_id),
        evidence=Evidence(
            source_tables=("AGR_USERS",),
            facts={"tcode": "SU01"},
            snapshot_ts=datetime.now(timezone.utc),
        ),
        risk=RiskAssessment(
            score=88.0, priority="P1", band="high", confidence=1.0,
            factors=("Base high severity",),
        ),
    )


def test_sarif_contains_one_rule_and_multiple_results():
    sarif = generate_sarif_report([finding_obj(), finding_obj(entity_id="U2")])
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert len(run["results"]) == 2
    assert run["results"][0]["properties"]["riskScore"] == 88.0
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("sap://")


def test_sarif_levels_map_from_severity():
    findings = [
        finding_obj("C", severity=Severity.CRITICAL),
        finding_obj("H", severity=Severity.HIGH),
        finding_obj("M", severity=Severity.MEDIUM),
        finding_obj("L", severity=Severity.LOW),
    ]
    levels = [result["level"] for result in generate_sarif_report(findings)["runs"][0]["results"]]
    assert levels == ["error", "error", "warning", "note"]


def test_finding_fingerprint_ignores_dynamic_score_fields():
    first = finding_dict(facts={"tcode": "SU01", "severity_score": 9.0})
    second = finding_dict(facts={"tcode": "SU01", "severity_score": 7.0})
    assert finding_fingerprint(first) == finding_fingerprint(second)


def test_finding_fingerprint_changes_with_security_relevant_evidence():
    first = finding_dict(facts={"tcode": "SU01"})
    second = finding_dict(facts={"tcode": "PFCG"})
    assert finding_fingerprint(first) != finding_fingerprint(second)


def test_diff_identifies_new_resolved_and_persistent_findings():
    baseline = {"scan_id": "base", "findings": [finding_dict("R1"), finding_dict("R2")]}
    current = {"scan_id": "current", "findings": [finding_dict("R1"), finding_dict("R3")]}
    diff = compare_scan_documents(baseline, current)
    assert diff["summary"] == {
        "baseline_findings": 2,
        "current_findings": 2,
        "new": 1,
        "resolved": 1,
        "persistent": 1,
        "severity_changed": 0,
        "net_change": 0,
    }
    assert diff["new_findings"][0]["rule_id"] == "R3"
    assert diff["resolved_findings"][0]["rule_id"] == "R2"


def test_diff_detects_severity_changes():
    baseline = {"findings": [finding_dict(severity="medium")]}
    current = {"findings": [finding_dict(severity="critical")]}
    diff = compare_scan_documents(baseline, current)
    assert diff["summary"]["severity_changed"] == 1
    assert diff["severity_changes"][0]["from"] == "medium"
    assert diff["severity_changes"][0]["to"] == "critical"


def test_markdown_diff_is_human_readable():
    diff = compare_scan_documents(
        {"scan_id": "base", "findings": []},
        {"scan_id": "current", "findings": [finding_dict()]},
    )
    rendered = render_markdown_diff(diff)
    assert "# SAP Security Drift Report" in rendered
    assert "New findings: **1**" in rendered
    assert "`R1`" in rendered
