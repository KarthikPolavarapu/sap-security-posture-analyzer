"""Scan and related engine-level data objects."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)

from sap_security_analyzer.model.enums import AnalyzerOutcome, ScanStatus


@dataclass
class ScanContext:
    """Passed by the engine to each analyzer's run() method.

    The analyzer copies relevant fields onto each Finding's provenance.
    """
    scan_id: str
    started_at: datetime
    snapshot_ts: datetime
    input_fingerprint: str
    rule_pack_fingerprint: str = ""
    connector_manifest: dict[str, Any] = field(default_factory=dict)
    contract_version: str = "2.0"
    analyzer_config: dict[str, Any] = field(default_factory=dict)


@dataclass
class Scan:
    """A single analysis run — first-class entity with its own identity."""
    scan_id: str
    started_at: datetime
    completed_at: datetime | None = None
    status: ScanStatus = ScanStatus.RUNNING
    input_fingerprint: str = ""
    contract_version: str = "2.0"
    schema_version: str = "2.0"
    triggered_by: str = "user"
    snapshot_ts: datetime = field(default_factory=_utcnow)
    source_label: str = ""
    analyzers_requested: list[str] = field(default_factory=list)
    findings_summary: dict[str, Any] = field(default_factory=dict)
    notes: str = ""

    @staticmethod
    def generate_id() -> str:
        return str(uuid.uuid4())


@dataclass
class ValidationResult:
    """Result of an analyzer's validate_inputs() call."""
    is_valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class AnalyzerRunStatus:
    """Per-analyzer outcome within a scan."""
    scan_id: str
    analyzer_id: str
    analyzer_version: str
    status: AnalyzerOutcome
    started_at: datetime
    completed_at: datetime | None = None
    findings_count: int = 0
    warnings: list[str] = field(default_factory=list)
    error_summary: str = ""


@dataclass
class FindingLifecycleEvent:
    """Append-only audit trail entry for a finding state change."""
    event_id: int | None = None  # auto-incremented in DB
    finding_id: str = ""
    occurred_at: datetime = field(default_factory=_utcnow)
    from_state: str = ""
    to_state: str = ""
    actor: str = "system"
    note: str = ""
