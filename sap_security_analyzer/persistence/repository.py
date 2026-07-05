"""SQLite-backed FindingsRepository implementation.

Per PERSISTENCE.md: findings stored as JSON payload + indexed hot columns.
Supports batched inserts, lifecycle events, analyzer run status.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator
from uuid import UUID

from sap_security_analyzer.model.finding import Finding
from sap_security_analyzer.model.scan import (
    AnalyzerRunStatus,
    FindingLifecycleEvent,
    Scan,
)

logger = logging.getLogger(__name__)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version       INTEGER PRIMARY KEY,
    applied_at    TEXT NOT NULL,
    description   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    scan_id              TEXT PRIMARY KEY,
    started_at           TEXT NOT NULL,
    completed_at         TEXT,
    status               TEXT NOT NULL,
    input_fingerprint    TEXT NOT NULL,
    contract_version     TEXT NOT NULL,
    schema_version       TEXT NOT NULL,
    triggered_by         TEXT NOT NULL,
    snapshot_ts          TEXT NOT NULL,
    source_label         TEXT,
    analyzers_requested  TEXT NOT NULL,
    findings_summary     TEXT NOT NULL,
    notes                TEXT
);

CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_status     ON scans(status);
CREATE INDEX IF NOT EXISTS idx_scans_fingerprint ON scans(input_fingerprint);

CREATE TABLE IF NOT EXISTS findings (
    finding_id           TEXT PRIMARY KEY,
    scan_id              TEXT NOT NULL REFERENCES scans(scan_id),
    rule_id              TEXT NOT NULL,
    rule_version         TEXT NOT NULL,
    category             TEXT NOT NULL,
    severity             TEXT NOT NULL,
    subject_entity_type  TEXT NOT NULL,
    subject_entity_id    TEXT NOT NULL,
    lifecycle_state      TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    schema_version       TEXT NOT NULL,
    payload              TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_scan     ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_rule     ON findings(rule_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_state    ON findings(lifecycle_state);
CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category);
CREATE INDEX IF NOT EXISTS idx_findings_subject  ON findings(subject_entity_type, subject_entity_id);
CREATE INDEX IF NOT EXISTS idx_findings_dedup    ON findings(rule_id, subject_entity_type, subject_entity_id);

CREATE TABLE IF NOT EXISTS finding_lifecycle_events (
    event_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id      TEXT NOT NULL REFERENCES findings(finding_id),
    occurred_at     TEXT NOT NULL,
    from_state      TEXT,
    to_state        TEXT NOT NULL,
    actor           TEXT NOT NULL,
    note            TEXT
);

CREATE INDEX IF NOT EXISTS idx_lifecycle_finding ON finding_lifecycle_events(finding_id, occurred_at);

CREATE TABLE IF NOT EXISTS analyzer_run_status (
    scan_id          TEXT NOT NULL REFERENCES scans(scan_id),
    analyzer_id      TEXT NOT NULL,
    analyzer_version TEXT NOT NULL,
    status           TEXT NOT NULL,
    started_at       TEXT NOT NULL,
    completed_at     TEXT,
    findings_count   INTEGER NOT NULL DEFAULT 0,
    warnings         TEXT,
    error_summary    TEXT,
    PRIMARY KEY (scan_id, analyzer_id)
);

CREATE INDEX IF NOT EXISTS idx_analyzer_status ON analyzer_run_status(status);
"""


class SQLiteRepository:
    """SQLite-backed implementation of the FindingsRepository protocol."""

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = str(db_path)
        self._conn: sqlite3.Connection | None = None

    def initialize(self) -> None:
        """Create/open the database and apply schema."""
        self._conn = sqlite3.connect(self._db_path)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.executescript(_SCHEMA_SQL)
        self._conn.commit()
        logger.info("Database initialized at %s", self._db_path)

    def close(self) -> None:
        if self._conn:
            self._conn.close()
            self._conn = None

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("Repository not initialized — call initialize() first")
        return self._conn

    # --- Scans ---

    def create_scan(self, scan: Scan) -> None:
        self.conn.execute(
            """INSERT INTO scans (scan_id, started_at, completed_at, status,
               input_fingerprint, contract_version, schema_version, triggered_by,
               snapshot_ts, source_label, analyzers_requested, findings_summary, notes)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                scan.scan_id,
                scan.started_at.isoformat(),
                scan.completed_at.isoformat() if scan.completed_at else None,
                scan.status.value,
                scan.input_fingerprint,
                scan.contract_version,
                scan.schema_version,
                scan.triggered_by,
                scan.snapshot_ts.isoformat(),
                scan.source_label,
                json.dumps(scan.analyzers_requested),
                json.dumps(scan.findings_summary),
                scan.notes,
            ),
        )
        self.conn.commit()

    def update_scan(self, scan: Scan) -> None:
        self.conn.execute(
            """UPDATE scans SET completed_at=?, status=?, findings_summary=?, notes=?
               WHERE scan_id=?""",
            (
                scan.completed_at.isoformat() if scan.completed_at else None,
                scan.status.value,
                json.dumps(scan.findings_summary),
                scan.notes,
                scan.scan_id,
            ),
        )
        self.conn.commit()

    def get_scan(self, scan_id: str) -> Scan | None:
        row = self.conn.execute(
            "SELECT * FROM scans WHERE scan_id=?", (scan_id,)
        ).fetchone()
        if not row:
            return None
        return self._row_to_scan(row)

    def list_scans(self, limit: int = 50) -> list[Scan]:
        rows = self.conn.execute(
            "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [self._row_to_scan(r) for r in rows]

    # --- Findings ---

    def insert_findings(self, scan_id: str, findings: Iterable[Finding]) -> int:
        """Insert a batch of findings. Returns the count inserted."""
        count = 0
        batch = []
        for f in findings:
            payload = json.dumps(f.to_dict())
            batch.append((
                f.finding_id,
                scan_id,
                f.rule_id,
                f.rule_version,
                f.category,
                f.severity.value,
                f.subject.entity_type,
                f.subject.entity_id,
                f.lifecycle.state.value,
                f.provenance.created_at.isoformat(),
                f.provenance.schema_version,
                payload,
            ))
            count += 1

            if len(batch) >= 100:
                self._insert_finding_batch(batch)
                batch = []

        if batch:
            self._insert_finding_batch(batch)

        return count

    def _insert_finding_batch(self, batch: list[tuple]) -> None:
        self.conn.executemany(
            """INSERT INTO findings (finding_id, scan_id, rule_id, rule_version,
               category, severity, subject_entity_type, subject_entity_id,
               lifecycle_state, created_at, schema_version, payload)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            batch,
        )
        self.conn.commit()

    def get_finding(self, finding_id: str) -> Finding | None:
        row = self.conn.execute(
            "SELECT payload FROM findings WHERE finding_id=?", (finding_id,)
        ).fetchone()
        if not row:
            return None
        return Finding.from_dict(json.loads(row[0]))

    def get_findings_for_scan(self, scan_id: str) -> list[Finding]:
        rows = self.conn.execute(
            "SELECT payload FROM findings WHERE scan_id=? ORDER BY category, severity",
            (scan_id,),
        ).fetchall()
        return [Finding.from_dict(json.loads(r[0])) for r in rows]

    def get_findings_by_rule(self, rule_id: str, scan_id: str | None = None) -> list[Finding]:
        if scan_id:
            rows = self.conn.execute(
                "SELECT payload FROM findings WHERE rule_id=? AND scan_id=?",
                (rule_id, scan_id),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT payload FROM findings WHERE rule_id=? ORDER BY created_at DESC",
                (rule_id,),
            ).fetchall()
        return [Finding.from_dict(json.loads(r[0])) for r in rows]

    def get_findings_by_category(self, category: str, scan_id: str) -> list[Finding]:
        rows = self.conn.execute(
            "SELECT payload FROM findings WHERE category=? AND scan_id=?",
            (category, scan_id),
        ).fetchall()
        return [Finding.from_dict(json.loads(r[0])) for r in rows]

    def count_findings(self, scan_id: str) -> dict[str, int]:
        """Return finding counts by severity for a scan."""
        rows = self.conn.execute(
            "SELECT severity, COUNT(*) FROM findings WHERE scan_id=? GROUP BY severity",
            (scan_id,),
        ).fetchall()
        return {r[0]: r[1] for r in rows}

    # --- Lifecycle ---

    def update_lifecycle(
        self, finding_id: str, to_state: str, actor: str, note: str | None = None
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()

        # Get current state
        row = self.conn.execute(
            "SELECT lifecycle_state FROM findings WHERE finding_id=?", (finding_id,)
        ).fetchone()
        if not row:
            raise ValueError(f"Finding not found: {finding_id}")
        from_state = row[0]

        # Update finding + add event in same transaction
        self.conn.execute(
            "UPDATE findings SET lifecycle_state=? WHERE finding_id=?",
            (to_state, finding_id),
        )
        self.conn.execute(
            """INSERT INTO finding_lifecycle_events
               (finding_id, occurred_at, from_state, to_state, actor, note)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (finding_id, now, from_state, to_state, actor, note),
        )

        # Update the JSON payload too
        payload_row = self.conn.execute(
            "SELECT payload FROM findings WHERE finding_id=?", (finding_id,)
        ).fetchone()
        if payload_row:
            data = json.loads(payload_row[0])
            data["lifecycle"]["state"] = to_state
            data["lifecycle"]["state_updated_at"] = now
            data["lifecycle"]["state_updated_by"] = actor
            self.conn.execute(
                "UPDATE findings SET payload=? WHERE finding_id=?",
                (json.dumps(data), finding_id),
            )

        self.conn.commit()

    # --- Analyzer status ---

    def record_analyzer_status(self, status: AnalyzerRunStatus) -> None:
        self.conn.execute(
            """INSERT OR REPLACE INTO analyzer_run_status
               (scan_id, analyzer_id, analyzer_version, status, started_at,
                completed_at, findings_count, warnings, error_summary)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                status.scan_id,
                status.analyzer_id,
                status.analyzer_version,
                status.status.value,
                status.started_at.isoformat(),
                status.completed_at.isoformat() if status.completed_at else None,
                status.findings_count,
                json.dumps(status.warnings) if status.warnings else None,
                status.error_summary,
            ),
        )
        self.conn.commit()

    def get_analyzer_statuses(self, scan_id: str) -> list[AnalyzerRunStatus]:
        rows = self.conn.execute(
            "SELECT * FROM analyzer_run_status WHERE scan_id=?", (scan_id,)
        ).fetchall()
        results = []
        for r in rows:
            results.append(AnalyzerRunStatus(
                scan_id=r[0],
                analyzer_id=r[1],
                analyzer_version=r[2],
                status=r[3],
                started_at=datetime.fromisoformat(r[4]),
                completed_at=datetime.fromisoformat(r[5]) if r[5] else None,
                findings_count=r[6],
                warnings=json.loads(r[7]) if r[7] else [],
                error_summary=r[8] or "",
            ))
        return results

    # --- Helpers ---

    def _row_to_scan(self, row: tuple) -> Scan:
        from sap_security_analyzer.model.enums import ScanStatus
        return Scan(
            scan_id=row[0],
            started_at=datetime.fromisoformat(row[1]),
            completed_at=datetime.fromisoformat(row[2]) if row[2] else None,
            status=ScanStatus(row[3]),
            input_fingerprint=row[4],
            contract_version=row[5],
            schema_version=row[6],
            triggered_by=row[7],
            snapshot_ts=datetime.fromisoformat(row[8]),
            source_label=row[9] or "",
            analyzers_requested=json.loads(row[10]),
            findings_summary=json.loads(row[11]),
            notes=row[12] or "",
        )
