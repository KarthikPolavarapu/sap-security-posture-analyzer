from sap_security_analyzer.cli import _default_db_path, _threshold_breached, build_parser
from sap_security_analyzer.model.enums import Severity
from types import SimpleNamespace


def test_input_alias_maps_to_data():
    args = build_parser().parse_args(["scan", "--input", "data/test_data"])
    assert args.data == "data/test_data"


def test_sarif_is_supported_output_format():
    args = build_parser().parse_args([
        "scan", "--data", "data/test_data", "--format", "sarif"
    ])
    assert args.format == "sarif"


def test_threshold_gate_uses_equal_or_higher_severity():
    findings = [SimpleNamespace(severity=Severity.HIGH)]
    assert _threshold_breached(findings, "high")
    assert _threshold_breached(findings, "medium")
    assert not _threshold_breached(findings, "critical")
    assert not _threshold_breached(findings, "none")


def test_default_database_is_user_scoped(monkeypatch, tmp_path):
    monkeypatch.delenv("SAP_SECURITY_ANALYZER_DB", raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data-home"))
    assert _default_db_path() == (
        tmp_path / "data-home" / "sap-security-analyzer" / "scans.db"
    ).resolve()
