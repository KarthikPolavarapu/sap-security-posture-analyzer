"""Shared scan orchestration and uploaded-table detection.

This module intentionally has no dependency on FastAPI, Streamlit, or another UI
framework. Both web front ends use it so the FastAPI service can run without
importing the Streamlit application and its process-level side effects.
"""

from __future__ import annotations

import io
import logging
import tempfile
from pathlib import Path
from typing import Any

from sap_security_analyzer.analyzers.behavioral_security import BehavioralSecurityAnalyzer
from sap_security_analyzer.analyzers.critical_access import CriticalAccessAnalyzer
from sap_security_analyzer.analyzers.role_design import RoleDesignAnalyzer
from sap_security_analyzer.analyzers.sod_analyzer import SoDAnalyzer
from sap_security_analyzer.analyzers.system_config import SystemConfigAnalyzer
from sap_security_analyzer.analyzers.user_security import UserSecurityAnalyzer
from sap_security_analyzer.engine.scanner import ScanEngine
from sap_security_analyzer.model.finding_group import group_findings_by_rule
from sap_security_analyzer.parsers.data_store import DataStore
from sap_security_analyzer.persistence.repository import SQLiteRepository

logger = logging.getLogger(__name__)

ANALYZER_CLASSES = {
    "user_security": UserSecurityAnalyzer,
    "sod": SoDAnalyzer,
    "critical_access": CriticalAccessAnalyzer,
    "role_design": RoleDesignAnalyzer,
    "system_config": SystemConfigAnalyzer,
    "behavioral_security": BehavioralSecurityAnalyzer,
}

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
    "behavioral_security": "Behavioral Security",
}

CATEGORY_DESCRIPTIONS = {
    "user_security": (
        "User account risks: default accounts left unlocked, dormant accounts, "
        "users with SUPER group, accounts that never logged in"
    ),
    "sod": (
        "Segregation of Duties violations: users who have conflicting roles "
        "(for example, can both create and approve a purchase order)"
    ),
    "critical_access": (
        "Users or roles with access to critical transactions or dangerous "
        "authorization objects"
    ),
    "role_design": (
        "Roles that are over-provisioned or assigned to an excessive number of users"
    ),
    "system_config": (
        "SAP system parameters that do not meet security baselines, including "
        "password, lockout, session, audit, and gateway controls"
    ),
    "behavioral_security": (
        "Security Audit Log and trace analytics for suspicious authentication, "
        "privilege escalation, and anomalous privileged activity"
    ),
}

ACCEPTED_TABLES = {
    "USR02": "User Master (accounts, lock status, login dates)",
    "AGR_USERS": "Role-to-User Assignments",
    "AGR_1251": "Authorization Values in Roles",
    "AGR_TCODES": "Transaction-to-Role Assignments",
    "AGR_DEFINE": "Role Definitions",
    "AGR_AGRS": "Composite Role Hierarchy",
    "USR41": "User Last Login Details",
    "USH02": "User Change History",
    "USR40": "Password Exclusion List",
    "USOBT_C": "Auth Object Check Indicators (customer)",
    "USOBX_C": "Auth Object Transaction Assignments (customer)",
    "TSTC": "Transaction Code Catalog",
    "TSTCT": "Transaction Code Descriptions",
    "SAL_EVENTS": "Security Audit Log / normalized security telemetry",
}


def identify_table(
    filename: str,
    file_buffer: io.BytesIO | None = None,
) -> tuple[str | None, str, Any | None]:
    """Identify an uploaded Excel, CSV, or TSV file without trusting its name."""
    from sap_security_analyzer.parsers.content_classifier import classify_dataframe
    from sap_security_analyzer.parsers.excel_parser import TABLE_SIGNATURES, detect_table_name, parse_excel

    stem = Path(filename).stem.upper()
    suffix = Path(filename).suffix.lower()
    if stem in ACCEPTED_TABLES:
        return stem, "filename", None
    for table in ACCEPTED_TABLES:
        if table in stem:
            return table, "filename", None
    if file_buffer is None:
        return None, "unknown", None

    dataframe = None
    tmp_path: Path | None = None
    try:
        if suffix in {".xlsx", ".xls"}:
            file_buffer.seek(0)
            detected = detect_table_name(file_buffer)
            file_buffer.seek(0)
            if detected and detected in ACCEPTED_TABLES:
                return detected, "se16", None
            with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
                tmp.write(file_buffer.read())
                tmp_path = Path(tmp.name)
            dataframe = parse_excel(tmp_path)
        elif suffix in {".csv", ".tsv"}:
            import pandas as pd

            file_buffer.seek(0)
            dataframe = pd.read_csv(
                file_buffer,
                sep="\t" if suffix == ".tsv" else ",",
                dtype=str,
                keep_default_na=False,
                nrows=5000,
            )
            dataframe.columns = [str(column).strip() for column in dataframe.columns]
        else:
            return None, "unknown", None

        all_values = {str(column).strip().upper() for column in dataframe.columns}
        for row in dataframe.head(5).itertuples(index=False, name=None):
            all_values.update(
                str(value).strip().upper()
                for value in row
                if value is not None and str(value).strip()
            )
        best_match = None
        best_score = 0.0
        for table, signature_columns in TABLE_SIGNATURES.items():
            score = len(signature_columns & all_values) / len(signature_columns)
            if score > best_score and score >= 0.5:
                best_score = score
                best_match = table
        if best_match in ACCEPTED_TABLES:
            return best_match, "heuristic", None

        results = classify_dataframe(dataframe)
        if results:
            best = results[0]
            table = best.canonical_table
            if table in ACCEPTED_TABLES or table == "SYSTEM_PARAMS":
                if best.tier == "auto_accept":
                    return table, "content_auto", best
                if best.tier == "ambiguous":
                    return table, "content_ambiguous", best
    except Exception:
        logger.debug("Unable to classify uploaded file %s", filename, exc_info=True)
    finally:
        file_buffer.seek(0)
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
    return None, "unknown", None


def run_scan_on_store(
    store: DataStore,
    compliance_registry: Any,
    rules_by_category: dict[str, list[Any]],
    label: str = "",
    repository: SQLiteRepository | None = None,
    connector_manifest: dict[str, Any] | None = None,
):
    """Run a scan using an optional durable repository."""

    owns_repository = repository is None
    tmpdir = tempfile.TemporaryDirectory() if owns_repository else None
    if repository is None:
        assert tmpdir is not None
        repository = SQLiteRepository(Path(tmpdir.name) / "scan.db")
        repository.initialize()
    try:
        analyzers = [
            analyzer_class(rules=rules_by_category.get(name, []))
            for name, analyzer_class in ANALYZER_CLASSES.items()
        ]
        engine = ScanEngine(analyzers, repository, compliance_registry)
        scan = engine.run_scan(
            store,
            source_label=label,
            connector_manifest=connector_manifest,
        )
        findings = repository.get_findings_for_scan(scan.scan_id)
        groups = group_findings_by_rule(findings)
    finally:
        if owns_repository:
            repository.close()
            assert tmpdir is not None
            tmpdir.cleanup()

    return scan, findings, groups
