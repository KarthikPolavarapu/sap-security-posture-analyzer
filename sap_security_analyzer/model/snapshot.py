"""Snapshot metadata — tracks what data was loaded and when."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class SnapshotMeta:
    """Metadata about the loaded data snapshot.

    Produced during data ingestion, consumed by analyzers
    (via DataStore.snapshot_metadata) and persisted on the Scan.
    """
    snapshot_ts: datetime
    source_system: str = ""
    tables_present: list[str] = field(default_factory=list)
    tables_missing: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    row_counts: dict[str, int] = field(default_factory=dict)
