"""Scan engine — orchestrates the full scan lifecycle.

Per ANALYZER_INTERFACE.md §4:
1. Create scan record
2. Load DataStore
3. For each analyzer: validate → run → persist findings
4. Finalize scan

Partial scans are first-class. Failing analyzers don't crash the scan.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import signal
import traceback
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sap_security_analyzer.analyzers.base import BaseAnalyzer
from sap_security_analyzer.compliance.loader import ComplianceRegistry
from sap_security_analyzer.compliance.scoring import build_compliance_posture
from sap_security_analyzer.engine.evidence_manifest import seal_evidence_manifest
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
from sap_security_analyzer.risk.authorization_graph import build_authorization_graph
from sap_security_analyzer.risk.correlation import correlate_attack_paths
from sap_security_analyzer.risk.scoring import assess_finding, build_scan_risk_summary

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
        connector_manifest: dict[str, Any] | None = None,
    ) -> Scan:
        """Execute a full scan against the loaded DataStore."""
        started_perf = time.perf_counter()
        now = datetime.now(timezone.utc)
        scan_id = Scan.generate_id()

        rule_pack_material = [
            {
                "analyzer": analyzer.id,
                "analyzer_version": analyzer.version,
                "rules": [
                    {"id": rule.id, "version": rule.version, "enabled": rule.enabled}
                    for rule in sorted(analyzer.rules, key=lambda item: item.id)
                ],
            }
            for analyzer in sorted(self.analyzers, key=lambda item: item.id)
        ]
        rule_pack_fingerprint = "sha256:" + hashlib.sha256(
            json.dumps(rule_pack_material, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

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
            rule_pack_fingerprint=rule_pack_fingerprint,
            connector_manifest=connector_manifest or {},
        )

        total_findings = 0
        severity_counts: Counter = Counter()
        category_counts: Counter = Counter()
        any_skipped = False
        any_failed = False
        evaluated_rules = []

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
                analyzer_findings_count = 0

                for finding in analyzer.run(data_store, scan_context):
                    # Denormalize compliance control names
                    finding = self._denormalize_compliance(finding)
                    finding.risk = assess_finding(finding)
                    findings_batch.append(finding)
                    analyzer_findings_count += 1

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
                analyzer_status.findings_count = analyzer_findings_count

                evaluated_rules.extend(rule for rule in analyzer.rules if rule.enabled)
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
        lifecycle_carry_forward = self.repository.inherit_lifecycle_for_scan(scan_id)
        scan.completed_at = datetime.now(timezone.utc)
        persisted_findings = self.repository.get_findings_for_scan(scan_id)
        total_rules = sum(len(analyzer.rules) for analyzer in self.analyzers)
        risk_summary = build_scan_risk_summary(persisted_findings, total_rules=total_rules)
        compliance_summary = build_compliance_posture(
            persisted_findings, evaluated_rules, self.compliance_registry
        )
        authorization_graph = build_authorization_graph(data_store)
        all_attack_paths = correlate_attack_paths(
            persisted_findings, data_store=data_store, limit=1000
        )
        attack_paths = all_attack_paths[:25]
        duration_ms = round((time.perf_counter() - started_perf) * 1000.0, 1)

        evidence_manifest = seal_evidence_manifest(
            {
                "schema_version": "1.0",
                "scan_id": scan.scan_id,
                "dataset_fingerprint": scan.input_fingerprint,
                "rule_pack_fingerprint": rule_pack_fingerprint,
                "connector": connector_manifest or dict(data_store.source_context),
                "source_artifacts": [
                    artifact.to_dict() for artifact in data_store.source_artifacts()
                ],
                "snapshot_warnings": list(data_store.snapshot_metadata.warnings),
            },
            signing_key=self.config.get("manifest_signing_key")
            or os.environ.get("SAP_SECURITY_ANALYZER_MANIFEST_SIGNING_KEY"),
            key_id=self.config.get("manifest_signing_key_id")
            or os.environ.get("SAP_SECURITY_ANALYZER_MANIFEST_SIGNING_KEY_ID", ""),
        )

        scan.findings_summary = {
            "total": total_findings,
            "by_severity": dict(severity_counts),
            "by_category": dict(category_counts),
            "risk": risk_summary,
            "compliance": compliance_summary,
            "attack_paths_count": len(all_attack_paths),
            "attack_paths": [path.to_dict() for path in attack_paths],
            "authorization_graph": authorization_graph.summary(),
            "lifecycle_carry_forward": lifecycle_carry_forward,
            "evidence_manifest": evidence_manifest,
            "rules_evaluated": total_rules,
            "duration_ms": duration_ms,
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
