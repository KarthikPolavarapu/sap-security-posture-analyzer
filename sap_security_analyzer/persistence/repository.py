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

from sap_security_analyzer.model.enums import LifecycleState
from sap_security_analyzer.model.finding import Finding
from sap_security_analyzer.model.finding_identity import finding_fingerprint_from_dict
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

CREATE TABLE IF NOT EXISTS finding_workflow_events (
    event_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id      TEXT NOT NULL REFERENCES findings(finding_id),
    occurred_at     TEXT NOT NULL,
    actor           TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    payload         TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_workflow_finding ON finding_workflow_events(finding_id, occurred_at);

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
        """Backward-compatible state transition routed through workflow governance.

        Keeping a single transition path prevents callers from bypassing accepted-risk,
        mitigation, resolution-verification, and false-positive evidence requirements.
        """
        self.update_workflow(
            finding_id,
            actor,
            state=to_state,
            note=note,
        )

    def update_workflow(
        self,
        finding_id: str,
        actor: str,
        *,
        state: str | None = None,
        owner: str | None = None,
        due_date: str | None = None,
        ticket_reference: str | None = None,
        mitigation: str | None = None,
        exception_justification: str | None = None,
        exception_expires_at: str | None = None,
        approved_by: str | None = None,
        resolution_verified: bool = False,
        note: str | None = None,
    ) -> Finding:
        """Update auditable workflow metadata and enforce governance invariants."""
        actor = actor.strip()
        if not actor:
            raise ValueError("Workflow actor is required")
        if state is not None:
            state = LifecycleState(state).value

        def normalize_datetime(value: str | None, field_name: str) -> str | None:
            if value is None:
                return None
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError(f"{field_name} must be a valid ISO-8601 datetime") from exc
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).isoformat()

        due_date = normalize_datetime(due_date, "due_date")
        exception_expires_at = normalize_datetime(
            exception_expires_at, "exception_expires_at"
        )

        row = self.conn.execute(
            "SELECT payload, lifecycle_state FROM findings WHERE finding_id=?",
            (finding_id,),
        ).fetchone()
        if not row:
            raise ValueError(f"Finding not found: {finding_id}")

        data = json.loads(row[0])
        lifecycle = data.setdefault("lifecycle", {})
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        changes: dict[str, object] = {}

        values = {
            "owner": owner,
            "due_date": due_date,
            "ticket_reference": ticket_reference,
            "mitigation": mitigation,
            "exception_justification": exception_justification,
            "exception_expires_at": exception_expires_at,
            "approved_by": approved_by,
        }
        for key, value in values.items():
            if value is not None:
                lifecycle[key] = value
                changes[key] = value

        target_state = state or lifecycle.get("state", row[1])
        if target_state == LifecycleState.ACCEPTED_RISK.value:
            required = {
                "exception_justification": lifecycle.get("exception_justification"),
                "exception_expires_at": lifecycle.get("exception_expires_at"),
                "approved_by": lifecycle.get("approved_by"),
            }
            missing = [name for name, value in required.items() if not value]
            if missing:
                raise ValueError(
                    "Accepted-risk findings require " + ", ".join(missing)
                )
            expiry = datetime.fromisoformat(
                str(lifecycle["exception_expires_at"]).replace("Z", "+00:00")
            )
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            if expiry <= now_dt:
                raise ValueError("Accepted-risk exception expiry must be in the future")
        if target_state in {
            LifecycleState.MITIGATED.value,
            LifecycleState.RESOLVED.value,
        } and not lifecycle.get("mitigation"):
            raise ValueError("Mitigated or resolved findings require mitigation evidence")
        if target_state == LifecycleState.RESOLVED.value:
            if not resolution_verified and not lifecycle.get("resolution_verified_at"):
                raise ValueError("Resolved findings require resolution verification")
        if target_state == LifecycleState.FALSE_POSITIVE.value and not note:
            raise ValueError("False-positive findings require an analyst note")

        previous_state = row[1]
        if state is not None:
            lifecycle["state"] = state
            lifecycle["state_updated_at"] = now
            lifecycle["state_updated_by"] = actor
            changes["state"] = state
            self.conn.execute(
                "UPDATE findings SET lifecycle_state=? WHERE finding_id=?",
                (state, finding_id),
            )
            self.conn.execute(
                """INSERT INTO finding_lifecycle_events
                   (finding_id, occurred_at, from_state, to_state, actor, note)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (finding_id, now, previous_state, state, actor, note),
            )

        if resolution_verified:
            lifecycle["resolution_verified_at"] = now
            lifecycle["resolution_verified_by"] = actor
            changes["resolution_verified_at"] = now
            changes["resolution_verified_by"] = actor

        if note:
            lifecycle.setdefault("notes", []).append(
                {"ts": now, "author": actor, "text": note}
            )
            changes["note"] = note

        self.conn.execute(
            "UPDATE findings SET payload=? WHERE finding_id=?",
            (json.dumps(data), finding_id),
        )
        self.conn.execute(
            """INSERT INTO finding_workflow_events
               (finding_id, occurred_at, actor, event_type, payload)
               VALUES (?, ?, ?, ?, ?)""",
            (finding_id, now, actor, "workflow_update", json.dumps(changes)),
        )
        self.conn.commit()
        updated = self.get_finding(finding_id)
        assert updated is not None
        return updated

    def get_workflow_events(self, finding_id: str) -> list[dict[str, object]]:
        rows = self.conn.execute(
            """SELECT event_id, occurred_at, actor, event_type, payload
               FROM finding_workflow_events WHERE finding_id=? ORDER BY occurred_at""",
            (finding_id,),
        ).fetchall()
        return [
            {
                "event_id": row[0],
                "occurred_at": row[1],
                "actor": row[2],
                "event_type": row[3],
                "payload": json.loads(row[4]),
            }
            for row in rows
        ]

    def inherit_lifecycle_for_scan(self, scan_id: str) -> dict[str, int]:
        """Carry workflow state by stable identity and reopen regressed findings."""
        rows = self.conn.execute(
            """SELECT finding_id, rule_id, subject_entity_type, subject_entity_id, payload
               FROM findings WHERE scan_id=?""",
            (scan_id,),
        ).fetchall()
        inherited = 0
        reopened = 0
        expired_exceptions = 0
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()

        for finding_id, rule_id, entity_type, entity_id, payload_text in rows:
            current_data = json.loads(payload_text)
            current_fingerprint = finding_fingerprint_from_dict(current_data)
            candidates = self.conn.execute(
                """SELECT payload FROM findings
                   WHERE scan_id<>? AND rule_id=? AND subject_entity_type=?
                     AND subject_entity_id=?
                   ORDER BY created_at DESC LIMIT 100""",
                (scan_id, rule_id, entity_type, entity_id),
            ).fetchall()
            previous_data = next(
                (
                    candidate
                    for (candidate_text,) in candidates
                    if finding_fingerprint_from_dict(
                        candidate := json.loads(candidate_text)
                    ) == current_fingerprint
                ),
                None,
            )
            if previous_data is None:
                continue

            previous_lifecycle = previous_data.get("lifecycle", {}) or {}
            state = previous_lifecycle.get("state", LifecycleState.OPEN.value)
            expiry_text = previous_lifecycle.get("exception_expires_at")
            exception_expired = False
            if expiry_text:
                try:
                    expiry = datetime.fromisoformat(str(expiry_text).replace("Z", "+00:00"))
                    if expiry.tzinfo is None:
                        expiry = expiry.replace(tzinfo=timezone.utc)
                    exception_expired = expiry <= now_dt
                except ValueError:
                    exception_expired = True

            current_lifecycle = current_data.setdefault("lifecycle", {})
            event_type = ""
            event_payload: dict[str, object] = {
                "source_finding_state": state,
                "stable_fingerprint": current_fingerprint,
            }

            if exception_expired and state == LifecycleState.ACCEPTED_RISK.value:
                current_lifecycle.update(previous_lifecycle)
                current_lifecycle.update({
                    "state": LifecycleState.REOPENED.value,
                    "state_updated_at": now,
                    "state_updated_by": "scan-engine",
                })
                current_lifecycle.setdefault("notes", []).append({
                    "ts": now,
                    "author": "scan-engine",
                    "text": "Risk exception expired while the finding remains present.",
                })
                state = LifecycleState.REOPENED.value
                expired_exceptions += 1
                reopened += 1
                event_type = "exception_expired"
            elif state in {
                LifecycleState.RESOLVED.value,
                LifecycleState.MITIGATED.value,
            }:
                current_lifecycle.update(previous_lifecycle)
                current_lifecycle.update({
                    "state": LifecycleState.REOPENED.value,
                    "state_updated_at": now,
                    "state_updated_by": "scan-engine",
                })
                current_lifecycle.setdefault("notes", []).append({
                    "ts": now,
                    "author": "scan-engine",
                    "text": "Finding reappeared after mitigation or resolution verification.",
                })
                state = LifecycleState.REOPENED.value
                reopened += 1
                event_type = "finding_reopened"
            elif state not in {
                LifecycleState.OPEN.value,
                LifecycleState.REOPENED.value,
            }:
                current_data["lifecycle"] = previous_lifecycle
                inherited += 1
                event_type = "workflow_inherited"
            else:
                continue

            self.conn.execute(
                "UPDATE findings SET lifecycle_state=?, payload=? WHERE finding_id=?",
                (state, json.dumps(current_data), finding_id),
            )
            self.conn.execute(
                """INSERT INTO finding_workflow_events
                   (finding_id, occurred_at, actor, event_type, payload)
                   VALUES (?, ?, ?, ?, ?)""",
                (
                    finding_id,
                    now,
                    "scan-engine",
                    event_type,
                    json.dumps(event_payload),
                ),
            )

        self.conn.commit()
        return {
            "inherited": inherited,
            "reopened": reopened,
            "expired_exceptions": expired_exceptions,
        }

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
