"""DataStore — canonical normalized data model with typed accessors.

Per DATA_CONTRACT.md §6: Analyzers see only this shape, never raw files.
Derived accessors are cached on first access for performance.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import stat
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from uuid import uuid4
from pathlib import Path
from typing import Iterable, Mapping

import pandas as pd

from sap_security_analyzer.model.entities import (
    Authorization,
    Parameter,
    Role,
    SecurityEvent,
    Transaction,
    User,
    UserRoleAssignment,
)
from sap_security_analyzer.model.snapshot import SnapshotMeta
from sap_security_analyzer.model.lineage import EvidenceLineage, SourceArtifact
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
    normalize_security_events,
    normalize_user_role_assignments,
    normalize_users,
)

logger = logging.getLogger(__name__)

MAX_INPUT_FILE_BYTES = 50 * 1024 * 1024
MAX_ZIP_ARCHIVE_BYTES = 100 * 1024 * 1024
MAX_ZIP_UNCOMPRESSED_BYTES = 250 * 1024 * 1024
MAX_ZIP_MEMBERS = 100
MAX_ZIP_COMPRESSION_RATIO = 100.0
_ALLOWED_INPUT_SUFFIXES = {".xlsx", ".xls", ".csv", ".tsv", ".json"}


class InputSecurityError(ValueError):
    """Raised when an input violates safe-ingestion limits."""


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
    "SAL_EVENTS": "security_events",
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
        self._security_events: list[SecurityEvent] = []
        self._snapshot: SnapshotMeta = SnapshotMeta(
            snapshot_ts=datetime.now(timezone.utc)
        )

        # Raw DataFrames (for tables not yet normalized — future domains)
        self._raw_tables: dict[str, pd.DataFrame] = {}
        self._source_artifacts: dict[str, SourceArtifact] = {}
        self._table_artifact_ids: dict[str, list[str]] = defaultdict(list)
        self._source_context: dict[str, str] = {
            "connector_id": "file_export",
            "source_system": "",
            "client": "",
        }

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

    def security_events(self) -> Iterable[SecurityEvent]:
        return iter(self._security_events)

    def table_dataframe(self, table_name: str) -> pd.DataFrame | None:
        """Return a defensive copy of a canonical source table for graph/evidence tooling."""
        frame = self._raw_tables.get(table_name.upper())
        return frame.copy() if frame is not None else None

    def source_artifacts(self) -> tuple[SourceArtifact, ...]:
        return tuple(self._source_artifacts.values())

    @property
    def source_context(self) -> Mapping[str, str]:
        return dict(self._source_context)

    def lineage_for_tables(
        self,
        tables: Iterable[str],
        dataset_fingerprint: str = "",
        rule_pack_fingerprint: str = "",
        record_refs: Iterable[str] = (),
    ) -> EvidenceLineage:
        artifact_ids = []
        missing = []
        for table in tables:
            ids = self._table_artifact_ids.get(table.upper(), [])
            artifact_ids.extend(ids)
            if not ids and table.upper() not in self._raw_tables and table.upper() != "SYSTEM_PARAMS":
                missing.append(table.upper())
        return EvidenceLineage(
            artifact_ids=tuple(dict.fromkeys(artifact_ids)),
            record_refs=tuple(record_refs),
            dataset_fingerprint=dataset_fingerprint or self.compute_fingerprint(),
            rule_pack_fingerprint=rule_pack_fingerprint,
            connector_id=self._source_context.get("connector_id", ""),
            source_system=self._source_context.get("source_system", ""),
            client=self._source_context.get("client", ""),
            extraction_ts=self._snapshot.snapshot_ts,
            completeness="partial" if missing or self._snapshot.warnings else "complete",
            warnings=tuple([*self._snapshot.warnings, *([f"Missing lineage for {t}" for t in missing])]),
        )

    @property
    def snapshot_metadata(self) -> SnapshotMeta:
        return self._snapshot

    def has_table(self, table_name: str) -> bool:
        """Check if a table was loaded (by canonical name like 'USR02')."""
        return table_name in self._snapshot.tables_present

    # --- Private helpers ---

    def _store_table(
        self,
        table_name: str,
        dataframe: pd.DataFrame,
        source_path: Path | None = None,
        source_uri: str = "",
        raw_bytes: bytes | None = None,
        metadata: dict[str, str] | None = None,
    ) -> None:
        canonical = table_name.upper()
        self._raw_tables[canonical] = dataframe
        if raw_bytes is None and source_path is not None:
            raw_bytes = source_path.read_bytes()
        if raw_bytes is None:
            raw_bytes = dataframe.to_csv(index=False).encode("utf-8")
        digest = hashlib.sha256(raw_bytes).hexdigest()
        artifact_id = f"artifact-{digest[:20]}"
        artifact = SourceArtifact(
            artifact_id=artifact_id,
            table_name=canonical,
            source_uri=source_uri or (str(source_path.resolve()) if source_path else f"memory://{canonical}"),
            sha256=f"sha256:{digest}",
            size_bytes=len(raw_bytes),
            row_count=len(dataframe),
            extracted_at=datetime.now(timezone.utc),
            connector_id=self._source_context.get("connector_id", "file_export"),
            source_system=self._source_context.get("source_system", ""),
            client=self._source_context.get("client", ""),
            metadata=metadata or {},
        )
        self._source_artifacts[artifact_id] = artifact
        if artifact_id not in self._table_artifact_ids[canonical]:
            self._table_artifact_ids[canonical].append(artifact_id)

    def set_source_context(
        self,
        connector_id: str,
        source_system: str = "",
        client: str = "",
    ) -> None:
        self._source_context = {
            "connector_id": connector_id,
            "source_system": source_system,
            "client": client,
        }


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
        connector_id: str = "file_export",
        source_system: str = "",
        client: str = "",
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
        store.set_source_context(connector_id, source_system=source_system, client=client)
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
        if not directory.exists() or not directory.is_dir():
            raise FileNotFoundError(f"Input directory not found: {directory}")

        files_in_dir = sorted(directory.iterdir())
        for path in files_in_dir:
            if path.is_dir():
                continue
            suffix = path.suffix.lower()
            if suffix in _ALLOWED_INPUT_SUFFIXES and path.stat().st_size > MAX_INPUT_FILE_BYTES:
                raise InputSecurityError(
                    f"Input file exceeds {MAX_INPUT_FILE_BYTES // (1024 * 1024)} MiB limit: {path.name}"
                )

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
                    self._store_table(table_name, df, source_path=path)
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
                    self._store_table(table_name, df, source_path=path)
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
                    self._store_table(table_name, df, source_path=path)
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
                    self._store_table(table_name, df, source_path=path)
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
        """Safely load supported files from a ZIP archive.

        Rejects path traversal, symlinks, oversized archives, excessive member
        counts, and suspicious compression ratios before writing any content.
        """
        import tempfile

        if zip_path.stat().st_size > MAX_ZIP_ARCHIVE_BYTES:
            raise InputSecurityError(
                f"ZIP archive exceeds {MAX_ZIP_ARCHIVE_BYTES // (1024 * 1024)} MiB limit: {zip_path.name}"
            )

        with zipfile.ZipFile(zip_path, "r") as zf:
            members = [info for info in zf.infolist() if not info.is_dir()]
            if len(members) > MAX_ZIP_MEMBERS:
                raise InputSecurityError(
                    f"ZIP archive contains {len(members)} files; limit is {MAX_ZIP_MEMBERS}"
                )

            total_uncompressed = sum(info.file_size for info in members)
            if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                raise InputSecurityError(
                    "ZIP archive expands beyond the configured uncompressed-size limit"
                )

            with tempfile.TemporaryDirectory() as tmpdir:
                target_dir = Path(tmpdir)
                extracted = 0
                for index, info in enumerate(members):
                    member_path = Path(info.filename)
                    if member_path.is_absolute() or ".." in member_path.parts:
                        raise InputSecurityError(
                            f"Unsafe ZIP member path rejected: {info.filename}"
                        )
                    mode = info.external_attr >> 16
                    if mode and stat.S_ISLNK(mode):
                        raise InputSecurityError(
                            f"Symbolic links are not accepted in ZIP uploads: {info.filename}"
                        )
                    if info.file_size > MAX_INPUT_FILE_BYTES:
                        raise InputSecurityError(
                            f"ZIP member exceeds input-file limit: {info.filename}"
                        )
                    compressed = max(info.compress_size, 1)
                    ratio = info.file_size / compressed
                    if ratio > MAX_ZIP_COMPRESSION_RATIO and info.file_size > 1024 * 1024:
                        raise InputSecurityError(
                            f"Suspicious ZIP compression ratio for {info.filename}: {ratio:.1f}:1"
                        )
                    suffix = member_path.suffix.lower()
                    if suffix not in _ALLOWED_INPUT_SUFFIXES:
                        continue

                    safe_name = f"{index:03d}_{member_path.name}"
                    destination = target_dir / safe_name
                    with zf.open(info, "r") as source, open(destination, "wb") as output:
                        while chunk := source.read(1024 * 1024):
                            output.write(chunk)
                    extracted += 1

                if extracted:
                    self._load_files_from_dir(target_dir)

    def _load_system_params_json(self, path: Path) -> None:
        """Load and fingerprint system parameters from a JSON artifact."""
        try:
            raw = path.read_bytes()
            data = json.loads(raw)
            self._parameters = normalize_parameters_json(data)
            frame = pd.DataFrame([
                {
                    "name": item.name,
                    "current_value": item.current_value,
                    "default_value": item.default_value,
                    "profile_source": item.profile_source,
                }
                for item in self._parameters
            ])
            self._store_table("SYSTEM_PARAMS", frame, source_path=path, raw_bytes=raw)
            logger.info("Loaded %d system parameters from %s", len(self._parameters), path.name)
        except Exception as e:
            logger.error("Failed to load system parameters from %s: %s", path.name, e)

    def _load_system_params_csv(self, path: Path) -> None:
        """Load and fingerprint system parameters from a CSV artifact."""
        try:
            raw = path.read_bytes()
            df = parse_csv(path)
            self._parameters = normalize_parameters_csv(df)
            self._store_table("SYSTEM_PARAMS", df, source_path=path, raw_bytes=raw)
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

        if "SAL_EVENTS" in self._raw_tables:
            self._security_events = normalize_security_events(self._raw_tables["SAL_EVENTS"])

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
        present = [
            table
            for table in all_tables
            if table in self._raw_tables or (table == "SYSTEM_PARAMS" and self._parameters)
        ]
        missing = [table for table in all_tables if table not in present]

        warnings = []
        if len(self._users) < 10:
            warnings.append(f"Low user count: {len(self._users)} users loaded")

        row_counts = {t: len(df) for t, df in self._raw_tables.items()}
        if self._parameters:
            row_counts["SYSTEM_PARAMS"] = len(self._parameters)

        self._snapshot = SnapshotMeta(
            snapshot_ts=datetime.now(timezone.utc),
            source_system=self._source_context.get("source_system", ""),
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
    def load_from_dataframes(
        cls,
        tables: Mapping[str, pd.DataFrame],
        system_params: list[Parameter] | None = None,
        connector_id: str = "memory",
        source_system: str = "",
        client: str = "",
        source_uris: Mapping[str, str] | None = None,
    ) -> "DataStore":
        """Build a canonical store from already-bounded connector output."""
        store = cls()
        store.set_source_context(connector_id, source_system=source_system, client=client)
        source_uris = source_uris or {}
        for table_name, dataframe in tables.items():
            canonical = table_name.upper()
            if canonical not in _TABLE_FILE_MAP:
                logger.warning("Connector returned unsupported table %s", canonical)
                continue
            frame = dataframe.copy()
            store._store_table(
                canonical,
                frame,
                source_uri=source_uris.get(canonical, f"{connector_id}://{canonical}"),
            )
        if system_params:
            store._parameters = list(system_params)
            params_df = pd.DataFrame([
                {
                    "name": item.name,
                    "current_value": item.current_value,
                    "default_value": item.default_value,
                    "profile_source": item.profile_source,
                }
                for item in system_params
            ])
            store._store_table(
                "SYSTEM_PARAMS",
                params_df,
                source_uri=source_uris.get("SYSTEM_PARAMS", f"{connector_id}://SYSTEM_PARAMS"),
            )
        store._normalize_all()
        store._finalize_snapshot(Path("."))
        return store

    @classmethod
    def load_from_uploaded_files(
        cls,
        uploaded_files: dict[str, "io.BytesIO"],
        system_params: list[Parameter] | None = None,
        classification_results: dict[str, ClassificationResult] | None = None,
        source_names: Mapping[str, str] | None = None,
        system_params_source_name: str = "system_params.json",
        system_params_raw_bytes: bytes | None = None,
        connector_id: str = "web_upload",
        source_system: str = "",
        client: str = "",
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
        store.set_source_context(connector_id, source_system=source_system, client=client)
        classification_results = classification_results or {}
        source_names = source_names or {}

        for table_name, buf in uploaded_files.items():
            canonical = table_name.upper()
            if canonical not in _TABLE_FILE_MAP:
                logger.warning("Skipping unrecognized table: %s", table_name)
                continue
            try:
                try:
                    size = buf.getbuffer().nbytes
                except (AttributeError, TypeError):
                    current = buf.tell()
                    buf.seek(0, 2)
                    size = buf.tell()
                    buf.seek(current)
                if size > MAX_INPUT_FILE_BYTES:
                    raise InputSecurityError(
                        f"Uploaded file for {canonical} exceeds the input-file limit"
                    )
                buf.seek(0)
                source_name = source_names.get(canonical, f"{canonical}.xlsx")
                suffix = Path(source_name).suffix.lower()
                prefix = buf.read(8)
                buf.seek(0)
                is_excel = suffix in {".xlsx", ".xls"} or prefix.startswith(b"PK") or prefix.startswith(b"\xd0\xcf\x11\xe0")
                if is_excel:
                    df = parse_excel(buf, filename=source_name)
                else:
                    separator = "\t" if suffix == ".tsv" else ","
                    df = pd.read_csv(buf, sep=separator, dtype=str, keep_default_na=False)
                    df.columns = [str(column).strip() for column in df.columns]

                # Apply column mapping if this file was content-classified
                if canonical in classification_results:
                    df = map_columns(df, classification_results[canonical])

                store._store_table(canonical, df, raw_bytes=buf.getvalue(), source_uri=f"upload://{source_name}")
                logger.info("Loaded table %s: %d rows (upload)", canonical, len(df))
            except InputSecurityError:
                raise
            except Exception as e:
                logger.error("Failed to load uploaded %s: %s", canonical, e)

        if system_params:
            store._parameters = list(system_params)
            params_frame = pd.DataFrame([
                {
                    "name": item.name,
                    "current_value": item.current_value,
                    "default_value": item.default_value,
                    "profile_source": item.profile_source,
                }
                for item in system_params
            ])
            store._store_table(
                "SYSTEM_PARAMS",
                params_frame,
                source_uri=f"upload://{system_params_source_name}",
                raw_bytes=system_params_raw_bytes,
            )

        store._normalize_all()

        # Build snapshot metadata (no data_dir, so inline it)
        all_tables = list(_TABLE_FILE_MAP.keys())
        present = [
            table
            for table in all_tables
            if table in store._raw_tables or (table == "SYSTEM_PARAMS" and store._parameters)
        ]
        missing = [table for table in all_tables if table not in present]
        row_counts = {t: len(df) for t, df in store._raw_tables.items()}
        if store._parameters:
            row_counts["SYSTEM_PARAMS"] = len(store._parameters)

        store._snapshot = SnapshotMeta(
            snapshot_ts=datetime.now(timezone.utc),
            source_system=store._source_context.get("source_system", ""),
            tables_present=present,
            tables_missing=missing,
            warnings=[],
            row_counts=row_counts,
        )
        return store

    def compute_fingerprint(self) -> str:
        """Compute a complete, order-insensitive SHA-256 content fingerprint.

        Every normalized row contributes to the digest.  Row hashes are sorted
        so harmless export ordering changes do not create false drift.
        """
        h = hashlib.sha256()
        for table_name in sorted(self._raw_tables):
            df = self._raw_tables[table_name]
            h.update(table_name.encode("utf-8"))
            ordered_columns = sorted(str(column) for column in df.columns)
            h.update(json.dumps(ordered_columns).encode("utf-8"))
            if len(df):
                normalized = df.reindex(columns=ordered_columns).astype(str)
                row_hashes = pd.util.hash_pandas_object(
                    normalized, index=False, categorize=True
                ).sort_values()
                h.update(row_hashes.to_numpy().tobytes())

        for parameter in sorted(self._parameters, key=lambda item: item.name):
            h.update(parameter.name.encode("utf-8"))
            h.update(str(parameter.current_value).encode("utf-8"))
            h.update(str(parameter.default_value).encode("utf-8"))
            h.update(str(parameter.profile_source).encode("utf-8"))

        return f"sha256:{h.hexdigest()}"
