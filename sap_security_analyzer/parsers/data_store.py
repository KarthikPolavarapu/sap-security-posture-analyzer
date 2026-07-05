"""DataStore — canonical normalized data model with typed accessors.

Per DATA_CONTRACT.md §6: Analyzers see only this shape, never raw files.
Derived accessors are cached on first access for performance.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping

import pandas as pd

from sap_security_analyzer.model.entities import (
    Authorization,
    Parameter,
    Role,
    Transaction,
    User,
    UserRoleAssignment,
)
from sap_security_analyzer.model.snapshot import SnapshotMeta
from sap_security_analyzer.parsers.content_classifier import (
    ClassificationResult,
    classify_dataframe,
)
from sap_security_analyzer.parsers.column_mapper import map_columns
from sap_security_analyzer.parsers.excel_parser import (
    identify_table_from_file,
    parse_csv,
    parse_excel,
)
from sap_security_analyzer.parsers.normalizer import (
    normalize_authorizations,
    normalize_parameters_csv,
    normalize_parameters_df,
    normalize_parameters_json,
    normalize_roles,
    normalize_user_role_assignments,
    normalize_users,
)

logger = logging.getLogger(__name__)

# Table name → attribute name on DataStore
_TABLE_FILE_MAP = {
    "USR02": "usr02",
    "USR41": "usr41",
    "USH02": "ush02",
    "USR40": "usr40",
    "AGR_USERS": "agr_users",
    "AGR_DEFINE": "agr_define",
    "AGR_AGRS": "agr_agrs",
    "AGR_1251": "agr_1251",
    "AGR_TCODES": "agr_tcodes",
    "USOBT_C": "usobt_c",
    "USOBX_C": "usobx_c",
    "TSTC": "tstc",
    "TSTCT": "tstct",
    "SYSTEM_PARAMS": "system_params",
}

# Content classifier domain_name -> canonical table name mapping
_DOMAIN_TO_TABLE = {
    "user_master": "USR02",
    "role_user_assignment": "AGR_USERS",
    "authorization_values": "AGR_1251",
    "role_transactions": "AGR_TCODES",
    "role_definition": "AGR_DEFINE",
    "composite_roles": "AGR_AGRS",
    "system_parameters": "SYSTEM_PARAMS",
}


class DataStore:
    """In-memory canonical model with typed accessors.

    Built by load_from_directory() or load_from_zip(). Analyzers consume
    this exclusively — never raw DataFrames or files.
    """

    def __init__(self) -> None:
        # Normalized domain objects
        self._users: list[User] = []
        self._roles: list[Role] = []
        self._assignments: list[UserRoleAssignment] = []
        self._authorizations: list[Authorization] = []
        self._parameters: list[Parameter] = []
        self._transactions: list[Transaction] = []
        self._snapshot: SnapshotMeta = SnapshotMeta(
            snapshot_ts=datetime.now(timezone.utc)
        )

        # Raw DataFrames (for tables not yet normalized — future domains)
        self._raw_tables: dict[str, pd.DataFrame] = {}

        # Caches for derived accessors
        self._user_by_id: dict[str, User] | None = None
        self._role_by_name: dict[str, Role] | None = None
        self._assignments_by_user: dict[str, list[UserRoleAssignment]] | None = None
        self._auths_by_role: dict[str, list[Authorization]] | None = None
        self._tcodes_by_role: dict[str, set[str]] | None = None

    # --- Primary accessors ---

    def users(self) -> Iterable[User]:
        return iter(self._users)

    def user(self, user_id: str) -> User | None:
        if self._user_by_id is None:
            self._user_by_id = {u.user_id: u for u in self._users}
        return self._user_by_id.get(user_id)

    def roles(self) -> Iterable[Role]:
        return iter(self._roles)

    def role(self, role_name: str) -> Role | None:
        if self._role_by_name is None:
            self._role_by_name = {r.role_name: r for r in self._roles}
        return self._role_by_name.get(role_name)

    def user_role_assignments(self) -> Iterable[UserRoleAssignment]:
        return iter(self._assignments)

    def user_role_assignments_for_user(self, user_id: str) -> Iterable[UserRoleAssignment]:
        if self._assignments_by_user is None:
            self._assignments_by_user = defaultdict(list)
            for a in self._assignments:
                self._assignments_by_user[a.user_id].append(a)
        return iter(self._assignments_by_user.get(user_id, []))

    def roles_for_user(self, user_id: str) -> Iterable[Role]:
        role_names = {a.role_name for a in self.user_role_assignments_for_user(user_id)}
        for name in role_names:
            r = self.role(name)
            if r:
                yield r

    def role_authorizations(self, role_name: str) -> Iterable[Authorization]:
        if self._auths_by_role is None:
            self._auths_by_role = defaultdict(list)
            for a in self._authorizations:
                self._auths_by_role[a.role_name].append(a)
        return iter(self._auths_by_role.get(role_name, []))

    def all_authorizations(self) -> Iterable[Authorization]:
        return iter(self._authorizations)

    def role_transactions(self, role_name: str) -> Iterable[str]:
        if self._tcodes_by_role is None:
            self._build_tcode_cache()
        return iter(self._tcodes_by_role.get(role_name, set()))

    def user_effective_transactions(self, user_id: str) -> Iterable[str]:
        """All transactions a user has via their roles (including composite/derived)."""
        if self._tcodes_by_role is None:
            self._build_tcode_cache()

        tcodes: set[str] = set()
        for assignment in self.user_role_assignments_for_user(user_id):
            role_tcodes = self._tcodes_by_role.get(assignment.role_name, set())
            tcodes.update(role_tcodes)

            # If composite, include child role tcodes
            r = self.role(assignment.role_name)
            if r and r.child_roles:
                for child_name in r.child_roles:
                    child_tcodes = self._tcodes_by_role.get(child_name, set())
                    tcodes.update(child_tcodes)

        return iter(tcodes)

    def parameters(self) -> Mapping[str, Parameter]:
        return {p.name: p for p in self._parameters}

    @property
    def snapshot_metadata(self) -> SnapshotMeta:
        return self._snapshot

    def has_table(self, table_name: str) -> bool:
        """Check if a table was loaded (by canonical name like 'USR02')."""
        return table_name in self._snapshot.tables_present

    # --- Private helpers ---

    def _build_tcode_cache(self) -> None:
        """Build role → transaction codes mapping from raw AGR_TCODES."""
        self._tcodes_by_role = defaultdict(set)
        df = self._raw_tables.get("AGR_TCODES")
        if df is not None:
            for _, row in df.iterrows():
                role = row.get("AGR_NAME", "")
                tcode = row.get("TCODE", "")
                if role and tcode:
                    self._tcodes_by_role[role].add(tcode)

    # --- Loading ---

    @classmethod
    def load_from_directory(
        cls,
        data_dir: Path,
        force_table: str | None = None,
    ) -> DataStore:
        """Load all recognized SAP data files from a directory.

        Supports:
        - .xlsx files matching table names (case-insensitive)
        - .csv / .tsv files matching table names
        - Content-based classification for unrecognized files
        - system_params.json or system_parameters.csv
        - ZIP files containing the above

        Args:
            data_dir: Path to data directory
            force_table: If set, treat ALL files as this table (bypasses detection)
        """
        store = cls()
        exports_dir = data_dir / "exports" if (data_dir / "exports").exists() else data_dir

        # Check for ZIP files first
        for zip_path in exports_dir.glob("*.zip"):
            store._load_zip(zip_path)

        # Load individual files
        store._load_files_from_dir(exports_dir, force_table=force_table)

        # Also check parent directory for system_params JSON
        if not store._parameters:
            if (data_dir / "system_params.json").exists():
                store._load_system_params_json(data_dir / "system_params.json")
            elif (data_dir / "system_parameters.json").exists():
                store._load_system_params_json(data_dir / "system_parameters.json")

        # Also check for system_params CSV in parent
        if not store._parameters:
            for csv_name in ("system_params.csv", "system_parameters.csv"):
                csv_path = data_dir / csv_name
                if csv_path.exists():
                    store._load_system_params_csv(csv_path)
                    break

        # Normalize loaded data into domain objects
        store._normalize_all()

        # Build snapshot metadata
        store._finalize_snapshot(data_dir)

        return store

    def _load_files_from_dir(
        self,
        directory: Path,
        force_table: str | None = None,
    ) -> None:
        """Load Excel, CSV, and JSON files, auto-detecting SAP table names.

        Detection order:
        1. force_table override (if provided)
        2. Filename/SE16 metadata detection (existing identify_table_from_file)
        3. Content-based classification (field dictionary matching)

        JSON files are treated as system parameters.
        """
        import sys
        print(f"[DS-DEBUG] _load_files_from_dir: directory={directory}, force_table={force_table}", file=sys.stderr)
        files_in_dir = sorted(directory.iterdir())
        print(f"[DS-DEBUG] Files found: {[f.name for f in files_in_dir if not f.is_dir()]}", file=sys.stderr)
        for path in files_in_dir:
            if path.is_dir():
                continue
            suffix = path.suffix.lower()

            # Handle JSON files as system parameters
            if suffix == ".json":
                self._load_system_params_json(path)
                continue

            if suffix not in (".xlsx", ".xls", ".csv", ".tsv"):
                continue

            # --- Step 1: Force override ---
            if force_table:
                table_name = force_table.upper()
                if table_name not in _TABLE_FILE_MAP:
                    logger.warning(
                        "force_table=%s not in known tables, skipping %s",
                        table_name, path.name,
                    )
                    continue
                try:
                    df = parse_excel(path) if suffix in (".xlsx", ".xls") else parse_csv(path)
                    self._raw_tables[table_name] = df
                    logger.info(
                        "Loaded table %s (forced): %d rows from %s",
                        table_name, len(df), path.name,
                    )
                except Exception as e:
                    logger.error("Failed to load %s: %s", path.name, e)
                continue

            # --- Step 2: Filename / SE16 detection (fast path) ---
            if suffix in (".xlsx", ".xls"):
                table_name = identify_table_from_file(path)
            else:
                table_name = path.stem.upper() if path.stem.upper() in _TABLE_FILE_MAP else None

            if table_name and table_name in _TABLE_FILE_MAP:
                try:
                    df = parse_excel(path) if suffix in (".xlsx", ".xls") else parse_csv(path)
                    self._raw_tables[table_name] = df
                    logger.info(
                        "Loaded table %s: %d rows from %s",
                        table_name, len(df), path.name,
                    )
                except Exception as e:
                    logger.error("Failed to load %s: %s", path.name, e)
                continue

            # --- Step 3: Content-based classification fallback ---
            try:
                df = parse_excel(path) if suffix in (".xlsx", ".xls") else parse_csv(path)
            except Exception as e:
                logger.error("Failed to parse %s: %s", path.name, e)
                continue

            results = classify_dataframe(df)
            if results and results[0].tier == "auto_accept":
                best = results[0]
                table_name = best.canonical_table
                if table_name in _TABLE_FILE_MAP:
                    df = map_columns(df, best)
                    self._raw_tables[table_name] = df
                    logger.info(
                        "Loaded table %s (content-classified as %s, confidence=%.2f): "
                        "%d rows from %s",
                        table_name, best.domain_name, best.confidence,
                        len(df), path.name,
                    )
                    continue

            if results and results[0].tier == "ambiguous":
                best = results[0]
                table_name = best.canonical_table
                if table_name in _TABLE_FILE_MAP:
                    df = map_columns(df, best)
                    self._raw_tables[table_name] = df
                    logger.warning(
                        "Loaded table %s (ambiguous classification as %s, "
                        "confidence=%.2f): %d rows from %s — "
                        "use --force-table to override",
                        table_name, best.domain_name, best.confidence,
                        len(df), path.name,
                    )
                    continue

            logger.debug("Skipping unrecognized file: %s", path.name)

    def _load_zip(self, zip_path: Path) -> None:
        """Extract and load files from a ZIP archive."""
        import tempfile
        with zipfile.ZipFile(zip_path, "r") as zf:
            with tempfile.TemporaryDirectory() as tmpdir:
                zf.extractall(tmpdir)
                self._load_files_from_dir(Path(tmpdir))

    def _load_system_params_json(self, path: Path) -> None:
        """Load system parameters from JSON file."""
        try:
            with open(path) as f:
                data = json.load(f)
            self._parameters = normalize_parameters_json(data)
            logger.info("Loaded %d system parameters from %s", len(self._parameters), path.name)
        except Exception as e:
            logger.error("Failed to load system parameters from %s: %s", path.name, e)

    def _load_system_params_csv(self, path: Path) -> None:
        """Load system parameters from CSV file."""
        try:
            df = parse_csv(path)
            self._parameters = normalize_parameters_csv(df)
            logger.info("Loaded %d system parameters from %s", len(self._parameters), path.name)
        except Exception as e:
            logger.error("Failed to load system parameters from %s: %s", path.name, e)

    def _normalize_all(self) -> None:
        """Convert raw DataFrames into typed domain objects."""
        if "USR02" in self._raw_tables:
            self._users = normalize_users(self._raw_tables["USR02"])

        if "AGR_USERS" in self._raw_tables:
            self._assignments = normalize_user_role_assignments(self._raw_tables["AGR_USERS"])

        if "AGR_1251" in self._raw_tables:
            self._authorizations = normalize_authorizations(self._raw_tables["AGR_1251"])

        self._roles = normalize_roles(
            agr_define_df=self._raw_tables.get("AGR_DEFINE"),
            agr_agrs_df=self._raw_tables.get("AGR_AGRS"),
            agr_users_df=self._raw_tables.get("AGR_USERS"),
        )

        # System parameters from DataFrame (content-classified upload)
        if "SYSTEM_PARAMS" in self._raw_tables and not self._parameters:
            self._parameters = normalize_parameters_df(
                self._raw_tables["SYSTEM_PARAMS"]
            )

    def _finalize_snapshot(self, data_dir: Path) -> None:
        """Build snapshot metadata from what was loaded."""
        all_tables = list(_TABLE_FILE_MAP.keys())
        present = [t for t in all_tables if t in self._raw_tables]
        missing = [t for t in all_tables if t not in self._raw_tables]

        warnings = []
        if len(self._users) < 10:
            warnings.append(f"Low user count: {len(self._users)} users loaded")

        row_counts = {t: len(df) for t, df in self._raw_tables.items()}
        if self._parameters:
            row_counts["system_parameters"] = len(self._parameters)

        self._snapshot = SnapshotMeta(
            snapshot_ts=datetime.now(timezone.utc),
            tables_present=present,
            tables_missing=missing,
            warnings=warnings,
            row_counts=row_counts,
        )

        logger.info(
            "DataStore ready: %d tables loaded (%s), %d missing (%s)",
            len(present), ", ".join(present),
            len(missing), ", ".join(missing),
        )

    @classmethod
    def load_from_uploaded_files(
        cls,
        uploaded_files: dict[str, "io.BytesIO"],
        system_params: list[Parameter] | None = None,
        classification_results: dict[str, ClassificationResult] | None = None,
    ) -> "DataStore":
        """Load from in-memory file buffers (e.g. Streamlit uploads).

        Args:
            uploaded_files: mapping of table_name (e.g. "USR02") → BytesIO buffer.
                table_name can be a detected/overridden canonical table name.
            system_params: optional pre-parsed parameters
            classification_results: optional mapping of table_name → ClassificationResult
                for column remapping on content-classified files.
        """
        store = cls()
        classification_results = classification_results or {}
        import sys; print(f"[DS-DEBUG] load_from_uploaded_files: tables={list(uploaded_files.keys())}", file=sys.stderr)

        for table_name, buf in uploaded_files.items():
            canonical = table_name.upper()
            if canonical not in _TABLE_FILE_MAP:
                logger.warning("Skipping unrecognized table: %s", table_name)
                continue
            try:
                buf.seek(0)
                df = parse_excel(buf, filename=f"{canonical}.xlsx")

                # Apply column mapping if this file was content-classified
                if canonical in classification_results:
                    df = map_columns(df, classification_results[canonical])

                store._raw_tables[canonical] = df
                logger.info("Loaded table %s: %d rows (upload)", canonical, len(df))
            except Exception as e:
                logger.error("Failed to load uploaded %s: %s", canonical, e)

        if system_params:
            store._parameters = system_params

        store._normalize_all()

        # Build snapshot metadata (no data_dir, so inline it)
        all_tables = list(_TABLE_FILE_MAP.keys())
        present = [t for t in all_tables if t in store._raw_tables]
        missing = [t for t in all_tables if t not in store._raw_tables]
        row_counts = {t: len(df) for t, df in store._raw_tables.items()}
        if store._parameters:
            row_counts["system_parameters"] = len(store._parameters)

        store._snapshot = SnapshotMeta(
            snapshot_ts=datetime.now(timezone.utc),
            tables_present=present,
            tables_missing=missing,
            warnings=[],
            row_counts=row_counts,
        )
        return store

    def compute_fingerprint(self) -> str:
        """Compute SHA256 fingerprint of the loaded data for dedup."""
        h = hashlib.sha256()
        for table_name in sorted(self._raw_tables.keys()):
            df = self._raw_tables[table_name]
            h.update(table_name.encode())
            h.update(str(len(df)).encode())
            # Hash first and last rows as a fast fingerprint
            if len(df) > 0:
                h.update(str(df.iloc[0].to_dict()).encode())
                h.update(str(df.iloc[-1].to_dict()).encode())
        return f"sha256:{h.hexdigest()[:16]}"
