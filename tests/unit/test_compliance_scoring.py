from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from sap_security_analyzer.compliance.loader import ComplianceRegistry
from sap_security_analyzer.compliance.scoring import build_compliance_posture
from sap_security_analyzer.model.enums import LifecycleState, Relevance, Severity
from sap_security_analyzer.model.finding import (
    Compliance,
    ComplianceControl,
    Evidence,
    Finding,
    Lifecycle,
    Subject,
)


ROOT = Path(__file__).resolve().parents[2]


def rule(rule_id: str, framework: str = "NIST_CSF_2.0", control_id: str = "PR.AA-01"):
    return SimpleNamespace(
        id=rule_id,
        enabled=True,
        compliance=(
            SimpleNamespace(
                framework=framework,
                control_id=control_id,
                relevance=Relevance.PRIMARY,
            ),
        ),
    )


def finding(rule_id: str, state: LifecycleState = LifecycleState.OPEN):
    now = datetime.now(timezone.utc)
    return Finding(
        finding_id=f"finding-{rule_id}",
        rule_id=rule_id,
        rule_version="1.0.0",
        title="Test finding",
        description="test",
        severity=Severity.HIGH,
        category="user_security",
        subject=Subject(entity_type="user", entity_id="U1"),
        evidence=Evidence(source_tables=("USR02",), facts={}, snapshot_ts=now),
        compliance=Compliance(controls=(
            ComplianceControl(
                framework="NIST_CSF_2.0",
                control_id="PR.AA-01",
                control_name="Identities and credentials",
                relevance=Relevance.PRIMARY,
            ),
        )),
        lifecycle=Lifecycle(state=state, state_updated_at=now),
    )


def get_control(summary, control_id):
    return next(c for c in summary["NIST_CSF_2.0"]["controls"] if c["id"] == control_id)


def test_mapped_rule_without_finding_is_pass():
    registry = ComplianceRegistry.load(ROOT / "compliance")
    summary = build_compliance_posture([], [rule("R1")], registry)
    control = get_control(summary, "PR.AA-01")
    assert control["status"] == "pass"
    assert control["mapped_rule_ids"] == ["R1"]


def test_open_finding_makes_mapped_control_fail():
    registry = ComplianceRegistry.load(ROOT / "compliance")
    summary = build_compliance_posture([finding("R1")], [rule("R1")], registry)
    framework = summary["NIST_CSF_2.0"]
    assert get_control(summary, "PR.AA-01")["status"] == "fail"
    assert framework["failed"] >= 1


def test_resolved_finding_allows_control_to_pass():
    registry = ComplianceRegistry.load(ROOT / "compliance")
    summary = build_compliance_posture(
        [finding("R1", LifecycleState.RESOLVED)], [rule("R1")], registry
    )
    assert get_control(summary, "PR.AA-01")["status"] == "pass"


def test_unmapped_control_is_untested_not_passed():
    registry = ComplianceRegistry.load(ROOT / "compliance")
    summary = build_compliance_posture([], [rule("R1")], registry)
    control = get_control(summary, "PR.AA-05")
    assert control["status"] == "untested"


def test_score_and_coverage_are_separate_metrics():
    registry = ComplianceRegistry.load(ROOT / "compliance")
    summary = build_compliance_posture([], [rule("R1")], registry)["NIST_CSF_2.0"]
    assert summary["score"] == 100.0
    assert 0 < summary["coverage"] < 100
