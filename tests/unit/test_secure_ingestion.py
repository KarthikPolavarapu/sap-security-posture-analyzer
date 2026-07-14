from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pandas as pd
import pytest

import sap_security_analyzer.parsers.data_store as data_store_module
from sap_security_analyzer.model.entities.parameter import Parameter
from sap_security_analyzer.parsers.data_store import DataStore, InputSecurityError


def test_fingerprint_is_order_insensitive():
    first = DataStore()
    first._raw_tables["USR02"] = pd.DataFrame([
        {"BNAME": "A", "MANDT": "100"},
        {"BNAME": "B", "MANDT": "100"},
    ])
    second = DataStore()
    second._raw_tables["USR02"] = pd.DataFrame([
        {"BNAME": "B", "MANDT": "100"},
        {"BNAME": "A", "MANDT": "100"},
    ])
    assert first.compute_fingerprint() == second.compute_fingerprint()


def test_fingerprint_detects_middle_row_changes():
    first = DataStore()
    first._raw_tables["USR02"] = pd.DataFrame([
        {"BNAME": "A"}, {"BNAME": "B"}, {"BNAME": "C"}
    ])
    second = DataStore()
    second._raw_tables["USR02"] = pd.DataFrame([
        {"BNAME": "A"}, {"BNAME": "CHANGED"}, {"BNAME": "C"}
    ])
    assert first.compute_fingerprint() != second.compute_fingerprint()


def test_fingerprint_includes_system_parameters():
    first = DataStore()
    first._parameters = [Parameter("login/min_password_lng", "8")]
    second = DataStore()
    second._parameters = [Parameter("login/min_password_lng", "12")]
    assert first.compute_fingerprint() != second.compute_fingerprint()


def test_zip_path_traversal_is_rejected(tmp_path: Path):
    archive = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../escape.csv", "A,B\n1,2\n")
    with pytest.raises(InputSecurityError, match="Unsafe ZIP member path"):
        DataStore()._load_zip(archive)


def test_suspicious_zip_compression_ratio_is_rejected(tmp_path: Path):
    archive = tmp_path / "bomb.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("USR02.csv", b"0" * (2 * 1024 * 1024))
    with pytest.raises(InputSecurityError, match="compression ratio"):
        DataStore()._load_zip(archive)


def test_uploaded_file_size_limit_is_enforced(monkeypatch):
    monkeypatch.setattr(data_store_module, "MAX_INPUT_FILE_BYTES", 10)
    with pytest.raises(InputSecurityError, match="exceeds"):
        DataStore.load_from_uploaded_files({"USR02": io.BytesIO(b"x" * 11)})


def test_directory_file_size_limit_is_enforced(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(data_store_module, "MAX_INPUT_FILE_BYTES", 10)
    (tmp_path / "USR02.csv").write_bytes(b"x" * 11)
    with pytest.raises(InputSecurityError, match="exceeds"):
        DataStore.load_from_directory(tmp_path)


def test_directory_metadata_marks_json_parameters_present(tmp_path: Path):
    (tmp_path / "System_Profile_Parameters.json").write_text(
        '{"login/min_password_lng": "8"}', encoding="utf-8"
    )
    store = DataStore.load_from_directory(tmp_path)
    assert "SYSTEM_PARAMS" in store.snapshot_metadata.tables_present
    assert "SYSTEM_PARAMS" not in store.snapshot_metadata.tables_missing
    assert store.snapshot_metadata.row_counts["SYSTEM_PARAMS"] == 1


def test_upload_metadata_marks_preparsed_parameters_present():
    store = DataStore.load_from_uploaded_files(
        {}, system_params=[Parameter("login/min_password_lng", "8")]
    )
    assert "SYSTEM_PARAMS" in store.snapshot_metadata.tables_present
    assert "SYSTEM_PARAMS" not in store.snapshot_metadata.tables_missing
    assert store.snapshot_metadata.row_counts["SYSTEM_PARAMS"] == 1
