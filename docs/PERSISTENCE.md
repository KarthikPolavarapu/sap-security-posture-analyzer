# Persistence & Scan Schema — SAP Security Posture Analyzer

**Status:** v2.1 current contract
**Owner:** Project maintainers
**Purpose:** Defines how scans and findings are persisted. Introduces the `Scan` object as a first-class entity (separate from Finding), specifies the SQLite table layout, indexing strategy, and the migration policy that lets the schema evolve without losing historical data.

---

## 1. Why this matters

A posture analyzer is only marginally useful if every run is throwaway. Persistence is what turns it into a tool with memory — drift detection, remediation tracking, comparison across time, audit-grade evidence trails.

This is also where v0 typically falls down: findings get rendered to a dashboard but never stored. Adding persistence later is a refactor; adding it now is a single migration.

---

## 2. Why SQLite for v1

- **Zero ops.** A single file. No server, no daemon, no network. Perfect for a desktop or single-tenant deployment.
- **Native JSON support.** SQLite has `json_extract` / `json_set` since 3.38. Lets us store the rich Finding object as JSON while keeping indexed columns for hot query paths.
- **Embedded full-text search** (`FTS5`) if/when needed for finding search.
- **Migration to Postgres later is trivial.** Same SQL dialect, same JSON semantics, same indexes. The persistence layer is abstracted behind a `FindingsRepository` interface so a backend swap doesn't touch analyzers or reports.

We do **not** use SQLite as a marketing point. It's an implementation detail. The repository interface is the contract.

---

## 3. Entities

Three core entities and one event log:

```
Scan                    — a single analysis run
Finding                 — atomic, per (rule, entity) pair
FindingLifecycleEvent   — audit trail of state changes on a finding
AnalyzerRunStatus       — per-analyzer outcome within a scan
```

### 3.1 Scan

A `Scan` is a first-class object distinct from the findings it produced. Has its own identity, lifecycle, and metadata.

```
Scan
├── scan_id (UUID)
├── started_at, completed_at
├── status (running | completed | failed | partial)
├── input_fingerprint (sha256 of normalized input)
├── contract_version (data contract version validated against)
├── triggered_by (user identifier, "system", or "scheduled")
├── snapshot_ts (when the source data was extracted from SAP)
├── source_label (free-form, e.g. "PRD-100 quarterly assessment")
├── analyzers_requested (list of analyzer ids the user asked to run)
├── findings_summary (denormalized counts by severity & status)
└── notes (optional)
```

`analyzers_requested` records intent; `analyzer_run_status` (§3.4) records what actually happened per analyzer. The pair lets you tell "I asked for SoD and Critical Access; SoD ran, Critical Access was skipped because AGR_TCODES was missing."

`status = partial` means at least one analyzer was skipped (missing tables) or failed; the scan completed with what was available.

### 3.2 Finding

Atomic. Conforms to the Findings Schema. Stored as JSON in a `payload` column with indexed columns for hot fields.

### 3.3 FindingLifecycleEvent

Append-only audit trail. Every state change on a finding produces an event. The Finding's current `lifecycle.state` is denormalized for fast querying; the events are the source of truth for history.

### 3.4 AnalyzerRunStatus

One row per (scan, analyzer). Records whether the analyzer ran, was skipped, or failed, plus warnings and findings count.

---

## 4. SQLite schema

### 4.1 `scans`

```sql
CREATE TABLE scans (
    scan_id              TEXT PRIMARY KEY,             -- UUID
    started_at           TEXT NOT NULL,                -- ISO 8601
    completed_at         TEXT,
    status               TEXT NOT NULL,                -- enum
    input_fingerprint    TEXT NOT NULL,
    contract_version     TEXT NOT NULL,
    schema_version       TEXT NOT NULL,                -- findings schema version at write time
    triggered_by         TEXT NOT NULL,
    snapshot_ts          TEXT NOT NULL,
    source_label         TEXT,
    analyzers_requested  TEXT NOT NULL,                -- JSON array of analyzer ids
    findings_summary     TEXT NOT NULL,                -- JSON: counts by severity/status
    notes                TEXT
);

CREATE INDEX idx_scans_started_at ON scans(started_at DESC);
CREATE INDEX idx_scans_status     ON scans(status);
CREATE INDEX idx_scans_fingerprint ON scans(input_fingerprint);
```

The `input_fingerprint` index supports "have we seen this exact input before?" queries — useful for skipping redundant scans and for diffing.

### 4.2 `findings`

```sql
CREATE TABLE findings (
    finding_id           TEXT PRIMARY KEY,             -- UUID
    scan_id              TEXT NOT NULL REFERENCES scans(scan_id),
    rule_id              TEXT NOT NULL,
    rule_version         TEXT NOT NULL,
    category             TEXT NOT NULL,
    severity             TEXT NOT NULL,
    subject_entity_type  TEXT NOT NULL,
    subject_entity_id    TEXT NOT NULL,
    lifecycle_state      TEXT NOT NULL,                -- denormalized current state
    created_at           TEXT NOT NULL,
    schema_version       TEXT NOT NULL,
    payload              TEXT NOT NULL                 -- full Finding object as JSON (includes tags)
);

CREATE INDEX idx_findings_scan        ON findings(scan_id);
CREATE INDEX idx_findings_rule        ON findings(rule_id);
CREATE INDEX idx_findings_severity    ON findings(severity);
CREATE INDEX idx_findings_state       ON findings(lifecycle_state);
CREATE INDEX idx_findings_category    ON findings(category);
CREATE INDEX idx_findings_subject     ON findings(subject_entity_type, subject_entity_id);
CREATE INDEX idx_findings_dedup       ON findings(rule_id, subject_entity_type, subject_entity_id);

-- Tag filtering uses an expression index over JSON.
-- SQLite supports json_each in an FTS-style virtual table for tag queries:
CREATE INDEX idx_findings_tags ON findings(json_extract(payload, '$.tags'));
```

The `idx_findings_dedup` index supports drift detection across scans — "show me all instances of USR-001 against user SAP* over time."

### 4.3 `finding_lifecycle_events`

```sql
CREATE TABLE finding_lifecycle_events (
    event_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id      TEXT NOT NULL REFERENCES findings(finding_id),
    occurred_at     TEXT NOT NULL,
    from_state      TEXT,
    to_state        TEXT NOT NULL,
    actor           TEXT NOT NULL,                     -- user or "system"
    note            TEXT
);

CREATE INDEX idx_lifecycle_finding   ON finding_lifecycle_events(finding_id, occurred_at);
```

Append-only. Never updated. The `findings.lifecycle_state` column is a cache of the latest event's `to_state` and must be kept in sync via the same transaction that writes the event.

### 4.4 `analyzer_run_status`

```sql
CREATE TABLE analyzer_run_status (
    scan_id          TEXT NOT NULL REFERENCES scans(scan_id),
    analyzer_id      TEXT NOT NULL,
    analyzer_version TEXT NOT NULL,
    status           TEXT NOT NULL,                    -- ran | skipped | failed
    started_at       TEXT NOT NULL,
    completed_at     TEXT,
    findings_count   INTEGER NOT NULL DEFAULT 0,
    warnings         TEXT,                             -- JSON array
    error_summary    TEXT,                             -- present if status = failed
    PRIMARY KEY (scan_id, analyzer_id)
);

CREATE INDEX idx_analyzer_status ON analyzer_run_status(status);
```

### 4.5 `schema_migrations`

```sql
CREATE TABLE schema_migrations (
    version       INTEGER PRIMARY KEY,
    applied_at    TEXT NOT NULL,
    description   TEXT NOT NULL
);
```

Standard migration tracker. Every DDL change ships as a numbered migration script. The application refuses to start if pending migrations exist.

---

## 5. Repository interface

Analyzers and reporting layers never touch SQLite directly. They go through:

```python
class FindingsRepository(Protocol):
    def create_scan(self, scan: Scan) -> None: ...
    def update_scan(self, scan: Scan) -> None: ...
    def get_scan(self, scan_id: UUID) -> Scan | None: ...
    def list_scans(self, *, limit: int, before: datetime | None) -> list[Scan]: ...

    def insert_findings(self, scan_id: UUID, findings: Iterable[Finding]) -> int:
        """Persist a batch of findings.
        The engine streams findings from analyzers via Iterator[Finding],
        buffers them internally (default batch size ~100), and calls this
        method per batch within a single transaction. Streaming-from-analyzer
        + batched-to-repository is the v1 pattern."""
        ...
    def get_finding(self, finding_id: UUID) -> Finding | None: ...
    def query_findings(self, query: FindingQuery) -> Iterator[Finding]: ...

    def update_lifecycle(self, finding_id: UUID, *, to_state: str,
                         actor: str, note: str | None) -> None: ...
    def get_lifecycle_history(self, finding_id: UUID) -> list[FindingLifecycleEvent]: ...

    def record_analyzer_status(self, scan_id: UUID, status: AnalyzerRunStatus) -> None: ...
```

`FindingQuery` is a structured filter: scan_id, rule_id, severity range, category, subject filter, lifecycle_state, time window. Built up programmatically. SQL is generated by the repository implementation.

The Postgres implementation will be a drop-in replacement.

---

## 6. Drift detection — the queries it enables

The dedup index on `(rule_id, subject_entity_type, subject_entity_id)` makes the following efficient:

- **"Did finding F persist into the most recent scan?"** Lookup by triple, filter by latest `scan_id`.
- **"What's the trend for SoD-P2P-001 over the last six scans?"** Group by `scan_id`, count.
- **"Which findings appeared for the first time in this scan?"** Anti-join against prior scans.
- **"Which findings disappeared since the previous scan?"** Anti-join in the other direction.

These are fundamental capabilities for posture management. Designing the schema around them now means they're free later.

---

## 7. Migration policy

### 7.1 Forward migrations

- Every schema change ships as a numbered migration script (`migrations/0007_add_tags_index.sql`).
- Migrations are idempotent and applied in order.
- The app reads `schema_migrations`, runs any unapplied migrations, then starts.

### 7.2 Backward compatibility for findings

Because `payload` stores the full Finding as JSON tagged with `schema_version`, older findings are readable by newer code as long as the Findings Schema follows its own versioning rules (additive minor changes, rare major bumps).

When the Findings Schema goes from 1.x to 2.0, a finding-level migration script transforms historical payloads. Migration is one-time and irreversible; the previous form is preserved in a backup column.

### 7.3 Cross-version queries

Indexed columns (`severity`, `category`, etc.) come from the JSON payload at insert time. Any new indexed column added later is backfilled in a migration script that re-reads `payload`.

---

## 8. Performance & scale

For v1 (single-tenant SQLite):

| Metric | Target |
|---|---|
| Findings per scan | up to 100,000 |
| Total scans retained | up to 1,000 |
| Total findings on disk | up to 10 million |
| Insert throughput | 5,000 findings/sec on a laptop |
| Query latency (indexed) | < 50 ms p95 |

These are comfortable for SQLite. Beyond this scale, the Postgres backend takes over.

Streaming inserts (one transaction per scan, batched commits every ~1,000 findings) keep memory bounded.

---

## 9. Open questions

1. Do we keep raw uploaded files in storage (alongside the database) for reproducibility, or only the fingerprint? Inclination: optional opt-in. Useful for audits, but raises data-retention obligations.
2. Soft-delete vs hard-delete for findings — should resolved findings be expungeable? Inclination: no for v1. The audit trail value outweighs the storage savings.
3. Do we encrypt the SQLite file at rest by default? Inclination: yes for a productized version (SQLCipher), no for the OSS core.
4. Should `scans` carry a `parent_scan_id` for re-runs against the same input? Probably yes in v1.1.
