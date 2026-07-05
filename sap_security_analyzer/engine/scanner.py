"""Scan engine — orchestrates the full scan lifecycle.

Per ANALYZER_INTERFACE.md §4:
1. Create scan record
2. Load DataStore
3. For each analyzer: validate → run → persist findings
4. Finalize scan

Partial scans are first-class. Failing analyzers don't crash the scan.
"""

from __future__ import annotations

import logging
import signal
import traceback
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sap_security_analyzer.analyzers.base import BaseAnalyzer
from sap_security_analyzer.compliance.loader import ComplianceRegistry
from sap_security_analyzer.model.enums import (
    AnalyzerOutcome,
    LifecycleState,
    ScanStatus,
)
from sap_security_analyzer.model.finding import ComplianceControl, Finding
from sap_security_analyzer.model.scan import (
    AnalyzerRunStatus,
    Scan,
    ScanContext,
    ValidationResult,
)
from sap_security_analyzer.parsers.data_store import DataStore
from sap_security_analyzer.persistence.repository import SQLiteRepository

logger = logging.getLogger(__name__)

# Per-rule timeout (seconds) — configurable
DEFAULT_RULE_TIMEOUT = 30


class ScanEngine:
    """Orchestrates a complete security scan.

    The engine knows HOW to invoke analyzers.
    Analyzers know HOW TO DETECT findings in their domain.
    Neither knows about the other beyond the BaseAnalyzer interface.
    """

    def __init__(
        self,
        analyzers: list[BaseAnalyzer],
        repository: SQLiteRepository,
        compliance_registry: ComplianceRegistry,
        config: dict[str, Any] | None = None,
    ) -> None:
        self.analyzers = analyzers
        self.repository = repository
        self.compliance_registry = compliance_registry
        self.config = config or {}

    def run_scan(
        self,
        data_store: DataStore,
        triggered_by: str = "user",
        source_label: str = "",
    ) -> Scan:
        """Execute a full scan against the loaded DataStore."""
        now = datetime.now(timezone.utc)
        scan_id = Scan.generate_id()

        scan = Scan(
            scan_id=scan_id,
            started_at=now,
            status=ScanStatus.RUNNING,
            input_fingerprint=data_store.compute_fingerprint(),
            triggered_by=triggered_by,
            snapshot_ts=data_store.snapshot_metadata.snapshot_ts,
            source_label=source_label,
            analyzers_requested=[a.id for a in self.analyzers],
        )

        # Persist the scan record
        self.repository.create_scan(scan)

        scan_context = ScanContext(
            scan_id=scan_id,
            started_at=now,
            snapshot_ts=data_store.snapshot_metadata.snapshot_ts,
            input_fingerprint=scan.input_fingerprint,
        )

        total_findings = 0
        severity_counts: Counter = Counter()
        category_counts: Counter = Counter()
        any_skipped = False
        any_failed = False

        for analyzer in self.analyzers:
            analyzer_start = datetime.now(timezone.utc)
            analyzer_status = AnalyzerRunStatus(
                scan_id=scan_id,
                analyzer_id=analyzer.id,
                analyzer_version=analyzer.version,
                status=AnalyzerOutcome.RAN,
                started_at=analyzer_start,
            )

            # Step 1: Validate inputs
            validation = analyzer.validate_inputs(data_store)
            if not validation.is_valid:
                logger.warning(
                    "Analyzer %s skipped: %s",
                    analyzer.id, "; ".join(validation.errors),
                )
                analyzer_status.status = AnalyzerOutcome.SKIPPED
                analyzer_status.completed_at = datetime.now(timezone.utc)
                analyzer_status.warnings = validation.errors
                self.repository.record_analyzer_status(analyzer_status)
                any_skipped = True
                continue

            if validation.warnings:
                analyzer_status.warnings = validation.warnings
                logger.info("Analyzer %s warnings: %s", analyzer.id, validation.warnings)

            # Step 2: Run the analyzer
            try:
                findings_batch: list[Finding] = []

                for finding in analyzer.run(data_store, scan_context):
                    # Denormalize compliance control names
                    finding = self._denormalize_compliance(finding)
                    findings_batch.append(finding)

                    # Batch persist every 100 findings
                    if len(findings_batch) >= 100:
                        self.repository.insert_findings(scan_id, findings_batch)
                        total_findings += len(findings_batch)
                        for f in findings_batch:
                            severity_counts[f.severity.value] += 1
                            category_counts[f.category] += 1
                        findings_batch = []

                # Flush remaining
                if findings_batch:
                    self.repository.insert_findings(scan_id, findings_batch)
                    total_findings += len(findings_batch)
                    for f in findings_batch:
                        severity_counts[f.severity.value] += 1
                        category_counts[f.category] += 1

                analyzer_status.status = AnalyzerOutcome.RAN
                analyzer_status.findings_count = sum(
                    1 for f in self.repository.get_findings_for_scan(scan_id)
                    if f.provenance.analyzer_id == analyzer.id
                )
                # Actually, let's count from what we processed
                analyzer_status.findings_count = total_findings - sum(
                    s.findings_count for s in self.repository.get_analyzer_statuses(scan_id)
                )

                logger.info(
                    "Analyzer %s completed: %d findings",
                    analyzer.id, analyzer_status.findings_count,
                )

            except Exception as e:
                logger.error(
                    "Analyzer %s failed: %s\n%s",
                    analyzer.id, e, traceback.format_exc(),
                )
                analyzer_status.status = AnalyzerOutcome.FAILED
                analyzer_status.error_summary = str(e)
                any_failed = True

            analyzer_status.completed_at = datetime.now(timezone.utc)
            self.repository.record_analyzer_status(analyzer_status)

        # Finalize scan
        scan.completed_at = datetime.now(timezone.utc)
        scan.findings_summary = {
            "total": total_findings,
            "by_severity": dict(severity_counts),
            "by_category": dict(category_counts),
        }

        if any_failed or any_skipped:
            scan.status = ScanStatus.PARTIAL
        else:
            scan.status = ScanStatus.COMPLETED

        self.repository.update_scan(scan)

        logger.info(
            "Scan %s %s: %d findings (%s)",
            scan_id, scan.status.value, total_findings,
            ", ".join(f"{k}={v}" for k, v in severity_counts.items()),
        )

        return scan

    def _denormalize_compliance(self, finding: Finding) -> Finding:
        """Fill in control_name on compliance controls from the registry catalog."""
        if not finding.compliance.controls:
            return finding

        updated_controls = []
        for ctrl in finding.compliance.controls:
            control_name = self.compliance_registry.get_control_name(
                ctrl.framework, ctrl.control_id
            )
            updated_controls.append(ComplianceControl(
                framework=ctrl.framework,
                control_id=ctrl.control_id,
                control_name=control_name or ctrl.control_name,
                relevance=ctrl.relevance,
            ))

        # Replace compliance on the finding
        from sap_security_analyzer.model.finding import Compliance
        finding.compliance = Compliance(controls=tuple(updated_controls))
        return finding
