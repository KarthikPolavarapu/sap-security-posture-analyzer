from __future__ import annotations

from datetime import datetime, timezone

from sap_security_analyzer.model.entities.assignment import UserRoleAssignment
from sap_security_analyzer.model.enums import Severity
from sap_security_analyzer.model.finding import Evidence, Finding, RiskAssessment, Subject
from sap_security_analyzer.parsers.data_store import DataStore
from sap_security_analyzer.risk.correlation import correlate_attack_paths


def finding(rule_id: str, category: str, entity_id: str = "USER1", entity_type: str = "user", score: float = 80.0):
    return Finding(
        finding_id=f"{rule_id}-{entity_id}",
        rule_id=rule_id,
        rule_version="1.0.0",
        title=rule_id,
        description="test",
        severity=Severity.HIGH,
        category=category,
        subject=Subject(entity_type=entity_type, entity_id=entity_id),
        evidence=Evidence(source_tables=("TEST",), facts={}, snapshot_ts=datetime.now(timezone.utc)),
        risk=RiskAssessment(score=score, priority="P1", band="high", confidence=1.0),
    )


def test_sod_plus_critical_access_creates_privileged_fraud_path():
    paths = correlate_attack_paths([
        finding("SOD-1", "sod"),
        finding("CA-1", "critical_access"),
    ])
    assert len(paths) == 1
    assert paths[0].pattern == "privileged_fraud_chain"
    assert paths[0].user_id == "USER1"
    assert paths[0].priority == "P0"


def test_three_domains_create_identity_privilege_fraud_chain():
    paths = correlate_attack_paths([
        finding("USR-1", "user_security", score=95),
        finding("SOD-1", "sod"),
        finding("CA-1", "critical_access"),
    ])
    assert paths[0].pattern == "identity_privilege_fraud_chain"
    assert set(paths[0].categories) == {"user_security", "sod", "critical_access"}
    assert paths[0].score == 100.0


def test_single_domain_does_not_create_attack_path():
    assert correlate_attack_paths([finding("CA-1", "critical_access")]) == []


def test_findings_for_different_users_do_not_correlate():
    paths = correlate_attack_paths([
        finding("SOD-1", "sod", entity_id="U1"),
        finding("CA-1", "critical_access", entity_id="U2"),
    ])
    assert paths == []


def test_role_findings_are_projected_to_assigned_users():
    store = DataStore()
    store._assignments = [UserRoleAssignment("USER1", "ROLE1", None, None)]
    paths = correlate_attack_paths([
        finding("RD-1", "role_design", entity_id="ROLE1", entity_type="role"),
        finding("CA-1", "critical_access"),
        finding("SOD-1", "sod"),
    ], data_store=store)
    assert len(paths) == 1
    assert "role_design" in paths[0].categories


def test_attack_path_id_is_deterministic():
    findings = [finding("SOD-1", "sod"), finding("CA-1", "critical_access")]
    first = correlate_attack_paths(findings)[0].attack_path_id
    second = correlate_attack_paths(list(reversed(findings)))[0].attack_path_id
    assert first == second
