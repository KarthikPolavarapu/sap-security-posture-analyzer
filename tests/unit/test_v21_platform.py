from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
import pytest

from sap_security_analyzer.cli import _load_infrastructure, _get_project_root, build_parser
from sap_security_analyzer.connectors import MockSAPConnector, ODataConnector, ScheduledDirectoryConnector
from sap_security_analyzer.engine.evidence_manifest import seal_evidence_manifest, verify_evidence_manifest
from sap_security_analyzer.engine.scanner import ScanEngine
from sap_security_analyzer.model.enums import LifecycleState, ScanStatus, Severity
from sap_security_analyzer.model.finding import Evidence, Finding, Subject
from sap_security_analyzer.model.finding_identity import (
    finding_fingerprint,
    finding_fingerprint_from_dict,
)
from sap_security_analyzer.model.scan import Scan
from sap_security_analyzer.parsers.data_store import DataStore, InputSecurityError
from sap_security_analyzer.parsers.normalizer import normalize_security_events
from sap_security_analyzer.persistence.repository import SQLiteRepository
from sap_security_analyzer.risk.authorization_graph import build_authorization_graph
from sap_security_analyzer.services.scan_service import identify_table


def _finding(finding_id: str, tcode: str) -> Finding:
    return Finding(
        finding_id=finding_id,
        rule_id="CA-001",
        rule_version="1.0.0",
        title=f"Critical transaction {tcode}",
        description="test",
        severity=Severity.HIGH,
        category="critical_access",
        subject=Subject(entity_type="user", entity_id="USER1"),
        evidence=Evidence(
            source_tables=("AGR_TCODES",),
            facts={"tcode": tcode},
            snapshot_ts=datetime.now(timezone.utc),
        ),
    )


def _scan(scan_id: str) -> Scan:
    now = datetime.now(timezone.utc)
    return Scan(
        scan_id=scan_id,
        started_at=now,
        completed_at=now,
        status=ScanStatus.COMPLETED,
        input_fingerprint=f"sha256:{scan_id}",
        snapshot_ts=now,
    )


def test_mock_connector_preserves_source_context_and_artifacts():
    result = MockSAPConnector().collect()
    assert result.manifest.connector_id == "mock_sap"
    assert result.data_store.source_context["source_system"] == "SYNTHETIC-S4"
    tables = {artifact.table_name for artifact in result.data_store.source_artifacts()}
    assert {"USR02", "AGR_USERS", "SYSTEM_PARAMS", "SAL_EVENTS"} <= tables
    assert all(artifact.sha256.startswith("sha256:") for artifact in result.data_store.source_artifacts())


def test_scheduled_connector_selects_newest_completed_drop(tmp_path):
    older = tmp_path / "2026-01-01"
    newer = tmp_path / "2026-01-02"
    incomplete = tmp_path / "2026-01-03"
    for directory in (older, newer, incomplete):
        directory.mkdir()
        (directory / "USR02.csv").write_text(
            "MANDT,BNAME,USTYP,UFLAG\n100,USER1,A,0\n", encoding="utf-8"
        )
    (older / ".complete").touch()
    (newer / ".complete").touch()
    os.utime(older, (time.time() - 100, time.time() - 100))
    os.utime(newer, None)

    result = ScheduledDirectoryConnector(tmp_path).collect()
    assert result.manifest.metadata["selected_export"] == str(newer.resolve())
    assert result.data_store.has_table("USR02")


def test_odata_pagination_is_bounded_and_same_origin(monkeypatch):
    connector = ODataConnector(
        base_url="https://sap.example.test/odata/",
        endpoints={"USR02": "users"},
        source_system="DEV",
        max_pages=2,
    )
    payloads = iter([
        {"value": [{"BNAME": "U1"}], "@odata.nextLink": "/odata/users?page=2"},
        {"value": [{"BNAME": "U2"}]},
    ])
    monkeypatch.setattr(connector, "_fetch_json", lambda _url: next(payloads))
    frame = connector._collect_table("users")
    assert frame["BNAME"].tolist() == ["U1", "U2"]
    with pytest.raises(InputSecurityError):
        connector._safe_url("https://evil.example/steal")


def test_odata_secret_fields_are_not_exposed_in_repr():
    connector = ODataConnector(
        base_url="https://sap.example.test/",
        endpoints={},
        source_system="DEV",
        username="reader",
        password="top-secret",
        bearer_token="bearer-secret",
    )
    rendered = repr(connector)
    assert "top-secret" not in rendered
    assert "bearer-secret" not in rendered


def test_authorization_graph_returns_evidence_backed_user_paths():
    store = MockSAPConnector().collect().data_store
    graph = build_authorization_graph(store)
    paths = graph.user_entitlements("ADMIN_KPOL", limit=20)
    assert graph.summary()["nodes"] > 100
    assert paths
    assert all(path["evidence_refs"] for path in paths)
    assert any("AGR_USERS" in ref for path in paths for ref in path["evidence_refs"])


def test_security_event_timestamps_are_normalized_to_utc():
    frame = pd.DataFrame([
        {
            "TIMESTAMP": "2026-07-12 23:15:00",
            "BNAME": "USER1",
            "EVENT_TYPE": "LOGIN",
            "RESULT": "SUCCESS",
        }
    ])
    event = normalize_security_events(frame)[0]
    assert event.timestamp.tzinfo is not None
    assert event.timestamp.utcoffset() == timedelta(0)


def test_uploaded_csv_can_be_classified_by_content():
    raw = io.BytesIO(
        b"MANDT,BNAME,USTYP,UFLAG,TRDAT,ERDAT\n100,USER1,A,0,20260701,20250101\n"
    )
    table, tier, result = identify_table("anonymous.csv", raw)
    assert table == "USR02"
    assert tier in {"heuristic", "content_auto", "content_ambiguous"}


def test_system_parameter_json_has_artifact_lineage(tmp_path):
    (tmp_path / "system_params.json").write_text(
        json.dumps({"login/min_password_lng": "6"}), encoding="utf-8"
    )
    store = DataStore.load_from_directory(tmp_path)
    lineage = store.lineage_for_tables(["SYSTEM_PARAMS"])
    assert lineage.artifact_ids
    artifacts = {item.artifact_id: item for item in store.source_artifacts()}
    assert artifacts[lineage.artifact_ids[0]].source_uri.endswith("system_params.json")


def test_evidence_manifest_digest_and_hmac_detect_tampering():
    manifest = seal_evidence_manifest(
        {"dataset_fingerprint": "sha256:data", "source_artifacts": []},
        signing_key="test-key",
        key_id="ci-test",
    )
    assert verify_evidence_manifest(manifest, "test-key")["valid"]
    tampered = json.loads(json.dumps(manifest))
    tampered["dataset_fingerprint"] = "sha256:tampered"
    result = verify_evidence_manifest(tampered, "test-key")
    assert not result["digest_valid"]
    assert not result["valid"]


def test_finding_lineage_round_trip_from_mock_scan(tmp_path):
    root = _get_project_root()
    _, _, compliance, rules_by_category = _load_infrastructure(root)
    from sap_security_analyzer.cli import _build_analyzers

    connector_result = MockSAPConnector().collect()
    repo = SQLiteRepository(tmp_path / "scan.db")
    repo.initialize()
    try:
        scan = ScanEngine(_build_analyzers(rules_by_category, ""), repo, compliance).run_scan(
            connector_result.data_store,
            connector_manifest=connector_result.manifest.to_dict(),
        )
        findings = repo.get_findings_for_scan(scan.scan_id)
    finally:
        repo.close()
    assert len(findings) == 272
    assert any(item.rule_id.startswith("BEH-") for item in findings)
    assert all(item.evidence.lineage.dataset_fingerprint == scan.input_fingerprint for item in findings)
    assert scan.findings_summary["authorization_graph"]["edges"] > 300
    assert scan.findings_summary["evidence_manifest"]["integrity"]["canonical_sha256"].startswith("sha256:")


def test_workflow_inheritance_uses_full_stable_fingerprint(tmp_path):
    repo = SQLiteRepository(tmp_path / "workflow.db")
    repo.initialize()
    try:
        repo.create_scan(_scan("first"))
        su01 = _finding("first-su01", "SU01")
        pfcg = _finding("first-pfcg", "PFCG")
        repo.insert_findings("first", [su01, pfcg])
        repo.update_workflow(
            su01.finding_id,
            "analyst",
            state=LifecycleState.ACKNOWLEDGED.value,
            owner="security-team",
        )

        repo.create_scan(_scan("second"))
        current_pfcg = _finding("second-pfcg", "PFCG")
        current_su01 = _finding("second-su01", "SU01")
        repo.insert_findings("second", [current_pfcg, current_su01])
        result = repo.inherit_lifecycle_for_scan("second")

        assert result["inherited"] == 1
        assert repo.get_finding(current_su01.finding_id).lifecycle.owner == "security-team"
        assert repo.get_finding(current_su01.finding_id).lifecycle.state == LifecycleState.ACKNOWLEDGED
        assert repo.get_finding(current_pfcg.finding_id).lifecycle.state == LifecycleState.OPEN
    finally:
        repo.close()


def test_resolved_finding_is_reopened_when_same_risk_reappears(tmp_path):
    repo = SQLiteRepository(tmp_path / "reopen.db")
    repo.initialize()
    try:
        repo.create_scan(_scan("first"))
        original = _finding("first-id", "SU01")
        repo.insert_findings("first", [original])
        repo.update_workflow(
            original.finding_id,
            "analyst",
            state=LifecycleState.RESOLVED.value,
            mitigation="Removed transaction access and verified role regeneration.",
            resolution_verified=True,
            note="Validated in QA.",
        )
        repo.create_scan(_scan("second"))
        recurring = _finding("second-id", "SU01")
        repo.insert_findings("second", [recurring])
        result = repo.inherit_lifecycle_for_scan("second")
        updated = repo.get_finding(recurring.finding_id)
        assert result["reopened"] == 1
        assert updated.lifecycle.state == LifecycleState.REOPENED
        assert any(event["event_type"] == "finding_reopened" for event in repo.get_workflow_events(recurring.finding_id))
    finally:
        repo.close()


def test_accepted_risk_requires_approval_justification_and_expiry(tmp_path):
    repo = SQLiteRepository(tmp_path / "governance.db")
    repo.initialize()
    try:
        repo.create_scan(_scan("scan"))
        finding = _finding("finding", "SU01")
        repo.insert_findings("scan", [finding])
        with pytest.raises(ValueError, match="Accepted-risk findings require"):
            repo.update_workflow(
                finding.finding_id,
                "analyst",
                state=LifecycleState.ACCEPTED_RISK.value,
            )
    finally:
        repo.close()


def test_cli_exposes_v21_commands_and_json_format():
    parser = build_parser()
    args = parser.parse_args(["rules", "coverage", "--format", "json"])
    assert args.rules_action == "coverage"
    assert args.format == "json"
    verify = parser.parse_args(["verify-manifest", "--report", "scan.json"])
    assert verify.command == "verify-manifest"


def test_stable_fingerprint_distinguishes_repeated_findings():
    assert finding_fingerprint(_finding("one", "SU01")) != finding_fingerprint(
        _finding("two", "PFCG")
    )


def test_fastapi_api_key_health_and_security_headers(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from sap_security_analyzer.web import server

    monkeypatch.setenv("SAP_SECURITY_ANALYZER_API_DB", str(tmp_path / "api.db"))
    monkeypatch.setenv("SAP_SECURITY_ANALYZER_API_KEY", "test-api-key")
    monkeypatch.setenv("SAP_SECURITY_ANALYZER_RATE_LIMIT_PER_MINUTE", "not-an-int")
    server._rate_windows.clear()
    server._request_metrics.clear()
    with TestClient(server.app) as client:
        unauthorized = client.get("/api/health")
        assert unauthorized.status_code == 401
        response = client.get("/api/health", headers={"X-API-Key": "test-api-key"})
        assert response.status_code == 200
        assert response.json()["status"] == "ok"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


def test_legacy_lifecycle_method_cannot_bypass_governance(tmp_path):
    repo = SQLiteRepository(tmp_path / "legacy-governance.db")
    repo.initialize()
    try:
        repo.create_scan(_scan("scan"))
        finding = _finding("finding", "SU01")
        repo.insert_findings("scan", [finding])
        with pytest.raises(ValueError, match="Accepted-risk findings require"):
            repo.update_lifecycle(
                finding.finding_id,
                LifecycleState.ACCEPTED_RISK.value,
                "analyst",
            )
    finally:
        repo.close()


def test_finding_identity_is_stable_across_python_hash_seeds(tmp_path):
    reports = []
    for seed in ("1", "8675309"):
        report = tmp_path / f"scan-{seed}.json"
        database = tmp_path / f"scan-{seed}.db"
        env = dict(os.environ, PYTHONHASHSEED=seed)
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "sap_security_analyzer.cli",
                "scan",
                "--connector",
                "mock",
                "--format",
                "json",
                "--output",
                str(report),
                "--db",
                str(database),
            ],
            cwd=_get_project_root(),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        reports.append(json.loads(report.read_text()))

    fingerprint_sets = [
        {finding_fingerprint_from_dict(item) for item in report["findings"]}
        for report in reports
    ]
    assert fingerprint_sets[0] == fingerprint_sets[1]

    critical = next(
        item
        for item in reports[0]["findings"]
        if item["rule_id"] == "CA-001"
        and item["subject"]["entity_id"] == "POWER_USER01"
        and item["evidence"]["facts"]["tcode"] == "SE38"
    )
    roles = critical["evidence"]["facts"]["role_names"]
    assert roles == sorted(roles)

    oversized_role = next(
        item for item in reports[0]["findings"] if item["rule_id"] == "RD-001"
    )
    sample = oversized_role["evidence"]["facts"]["sample_tcodes"]
    assert sample == sorted(sample)
