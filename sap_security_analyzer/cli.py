"""Command-line interface for the SAP Security Posture Analyzer."""

from __future__ import annotations

import argparse
import json
import logging
import os
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

from sap_security_analyzer import __version__
from sap_security_analyzer.analyzers.behavioral_security import BehavioralSecurityAnalyzer
from sap_security_analyzer.analyzers.critical_access import CriticalAccessAnalyzer
from sap_security_analyzer.analyzers.role_design import RoleDesignAnalyzer
from sap_security_analyzer.analyzers.sod_analyzer import SoDAnalyzer
from sap_security_analyzer.analyzers.system_config import SystemConfigAnalyzer
from sap_security_analyzer.analyzers.user_security import UserSecurityAnalyzer
from sap_security_analyzer.compliance.loader import ComplianceRegistry
from sap_security_analyzer.connectors import (
    FileExportConnector,
    MockSAPConnector,
    ODataConnector,
    ScheduledDirectoryConnector,
)
from sap_security_analyzer.engine.rule_loader import load_rules
from sap_security_analyzer.engine.evidence_manifest import verify_evidence_manifest
from sap_security_analyzer.engine.rule_quality import build_rule_coverage, diff_rule_packs, lint_rule_documents
from sap_security_analyzer.engine.scanner import ScanEngine
from sap_security_analyzer.model.enums import LifecycleState
from sap_security_analyzer.model.finding_group import group_findings_by_rule
from sap_security_analyzer.model.finding_identity import finding_fingerprint
from sap_security_analyzer.model.registry import CategoryRegistry, EntityTypeRegistry
from sap_security_analyzer.parsers.data_store import DataStore
from sap_security_analyzer.paths import get_resource_root
from sap_security_analyzer.persistence.repository import SQLiteRepository
from sap_security_analyzer.reporting.diff_report import (
    compare_scan_documents,
    load_scan_document,
    render_markdown_diff,
)
from sap_security_analyzer.reporting.sarif_report import generate_sarif_report
from sap_security_analyzer.risk.authorization_graph import build_authorization_graph


ANALYZER_CLASSES = {
    "user_security": UserSecurityAnalyzer,
    "sod": SoDAnalyzer,
    "critical_access": CriticalAccessAnalyzer,
    "role_design": RoleDesignAnalyzer,
    "system_config": SystemConfigAnalyzer,
    "behavioral_security": BehavioralSecurityAnalyzer,
}

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _get_project_root() -> Path:
    """Locate rules, registries, and compliance catalogs."""
    return get_resource_root()


def _default_db_path() -> Path:
    """Return a user-scoped history database path without modifying scan inputs."""
    override = os.environ.get("SAP_SECURITY_ANALYZER_DB")
    if override:
        return Path(override).expanduser().resolve()

    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return (base / "sap-security-analyzer" / "scans.db").resolve()


def _load_infrastructure(root: Path):
    categories = CategoryRegistry.load(root / "registries" / "categories.yaml")
    entity_types = EntityTypeRegistry.load(root / "registries" / "entity_types.yaml")
    compliance = ComplianceRegistry.load(root / "compliance")
    rules_by_category = load_rules(root / "rules", categories, entity_types, compliance)
    return categories, entity_types, compliance, rules_by_category




def _collect_store(args: argparse.Namespace):
    connector_name = getattr(args, "connector", "file")
    source_system = getattr(args, "source_system", "") or ""
    client = getattr(args, "client", "") or ""

    if connector_name == "mock":
        connector = MockSAPConnector(
            data_dir=Path(args.data).expanduser().resolve() if getattr(args, "data", None) else None,
            source_system=source_system or "SYNTHETIC-S4",
            client=client or "100",
        )
    elif connector_name == "scheduled":
        if not getattr(args, "data", None):
            raise ValueError("--data is required for the scheduled connector")
        connector = ScheduledDirectoryConnector(
            root_dir=Path(args.data).expanduser().resolve(),
            pattern=getattr(args, "schedule_pattern", "*"),
            completion_marker=getattr(args, "completion_marker", ".complete"),
            source_system=source_system,
            client=client,
        )
    elif connector_name == "odata":
        config_path = getattr(args, "connector_config", None)
        if not config_path:
            raise ValueError("--connector-config is required for the OData connector")
        config = json.loads(Path(config_path).expanduser().read_text(encoding="utf-8"))
        username = os.environ.get(config.pop("username_env", ""), "")
        password = os.environ.get(config.pop("password_env", ""), "")
        bearer = os.environ.get(config.pop("bearer_token_env", ""), "")
        connector = ODataConnector(
            username=username,
            password=password,
            bearer_token=bearer,
            source_system=source_system or config.pop("source_system", ""),
            client=client or config.pop("client", ""),
            **config,
        )
    else:
        if not getattr(args, "data", None):
            raise ValueError("--data is required for the file connector")
        data_dir = Path(args.data).expanduser().resolve()
        if not data_dir.exists() or not data_dir.is_dir():
            raise ValueError(f"input directory does not exist or is not a directory: {data_dir}")
        connector = FileExportConnector(
            data_dir=data_dir,
            source_system=source_system,
            client=client,
            force_table=getattr(args, "force_table", None),
        )

    result = connector.collect()
    return result.data_store, result.manifest

def _build_analyzers(rules_by_category: dict, requested: str) -> list:
    selected = requested.split(",") if requested else list(ANALYZER_CLASSES)
    analyzers = []
    unknown = []
    for name in selected:
        normalized = name.strip()
        cls = ANALYZER_CLASSES.get(normalized)
        if cls is None:
            unknown.append(normalized)
            continue
        analyzers.append(cls(rules=rules_by_category.get(normalized, [])))
    if unknown:
        raise ValueError(f"Unknown analyzer(s): {', '.join(unknown)}")
    if not analyzers:
        raise ValueError("No analyzers selected")
    return analyzers


def _resolve_output_path(requested: str, fmt: str, scan_id: str) -> Path:
    path = Path(requested)
    suffixes = {"json": ".json", "html": ".html", "sarif": ".sarif"}
    if path.exists() and path.is_dir():
        path = path / f"sap-security-scan-{scan_id[:8]}{suffixes[fmt]}"
    elif not path.suffix:
        path = path.with_suffix(suffixes[fmt])
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _write_scan_output(fmt: str, path: Path, scan, findings, groups, compliance) -> None:
    if fmt == "json":
        document = {
            "tool": {"name": "SAP Security Posture Analyzer", "version": __version__},
            "scan_id": scan.scan_id,
            "status": scan.status.value,
            "started_at": scan.started_at.isoformat(),
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "input_fingerprint": scan.input_fingerprint,
            "source_label": scan.source_label,
            "summary": scan.findings_summary,
            "risk": scan.findings_summary.get("risk", {}),
            "attack_paths": scan.findings_summary.get("attack_paths", []),
            "findings": [finding.to_dict() for finding in findings],
        }
        path.write_text(json.dumps(document, indent=2, default=str), encoding="utf-8")
    elif fmt == "html":
        from sap_security_analyzer.reporting.html_report import generate_html_report

        path.write_text(
            generate_html_report(scan, findings, groups, compliance),
            encoding="utf-8",
        )
    elif fmt == "sarif":
        path.write_text(
            json.dumps(generate_sarif_report(findings, version=__version__), indent=2, default=str),
            encoding="utf-8",
        )
    else:  # pragma: no cover - argparse prevents this
        raise ValueError(f"Unsupported output format: {fmt}")


def _threshold_breached(findings, threshold: str) -> bool:
    if threshold == "none":
        return False
    minimum = _SEVERITY_RANK[threshold]
    return any(_SEVERITY_RANK[finding.severity.value] >= minimum for finding in findings)


def cmd_scan(args: argparse.Namespace) -> int:
    """Execute a security scan and optionally emit a machine-readable report."""
    root = _get_project_root()

    _, _, compliance, rules_by_category = _load_infrastructure(root)
    total_rules = sum(len(rules) for rules in rules_by_category.values())
    print(f"Loaded {total_rules} rules across {len(rules_by_category)} categories")

    try:
        analyzers = _build_analyzers(rules_by_category, args.analyzer)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"Collecting data with connector '{args.connector}'...")
    try:
        store, connector_manifest = _collect_store(args)
    except Exception as exc:
        print(f"error: failed to collect input data: {exc}", file=sys.stderr)
        return 2
    print(
        f"Connector: {connector_manifest.connector_id} | "
        f"system={connector_manifest.source_system or 'unspecified'} | "
        f"client={connector_manifest.client or 'unspecified'}"
    )

    meta = store.snapshot_metadata
    print(f"Tables loaded: {', '.join(meta.tables_present) or 'none'}")
    if meta.tables_missing:
        print(f"Tables missing: {', '.join(meta.tables_missing)}")
    for warning in meta.warnings:
        print(f"Input warning: {warning}")

    db_path = Path(args.db).expanduser().resolve() if args.db else _default_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    repo = SQLiteRepository(db_path)
    repo.initialize()

    try:
        engine = ScanEngine(analyzers, repo, compliance)
        print(f"\nRunning scan with {len(analyzers)} analyzers...")
        scan = engine.run_scan(
            store,
            source_label=args.label or "",
            connector_manifest=connector_manifest.to_dict(),
        )
        findings = repo.get_findings_for_scan(scan.scan_id)
        groups = group_findings_by_rule(findings)
    finally:
        repo.close()

    risk = scan.findings_summary.get("risk", {})
    print(f"\n{'=' * 68}")
    print(f"  SCAN COMPLETE — {scan.status.value.upper()}")
    print(f"{'=' * 68}")
    print(f"  Scan ID:       {scan.scan_id}")
    print(f"  Fingerprint:   {scan.input_fingerprint}")
    print(f"  Findings:      {len(findings)}")
    print(f"  Posture score: {risk.get('posture_score', 'n/a')}/100 ({risk.get('posture_band', 'n/a')})")
    print(f"  Attack paths:  {scan.findings_summary.get('attack_paths_count', 0)}")
    print(f"  Duration:      {scan.findings_summary.get('duration_ms', 0)} ms")
    print(f"  Severity:      {scan.findings_summary.get('by_severity', {})}")
    print(f"{'=' * 68}\n")

    for group in groups:
        group_findings = [finding for finding in findings if finding.rule_id == group.rule_id]
        max_risk = max((finding.risk.score for finding in group_findings), default=0)
        priority = max(
            (finding.risk.priority for finding in group_findings),
            key=lambda p: {"P0": 4, "P1": 3, "P2": 2, "P3": 1, "P4": 0}.get(p, 0),
            default="P4",
        )
        print(
            f"  [{group.severity.value.upper():8s}] [{priority}] "
            f"{group.rule_id}: {group.rule_title}"
        )
        print(
            f"             {group.total_count} finding(s) | {group.category} | "
            f"max risk {max_risk:.1f}"
        )

    attack_paths = scan.findings_summary.get("attack_paths", [])
    if attack_paths:
        print("\n  Top correlated attack paths")
        for path in attack_paths[:5]:
            print(
                f"  [{path['priority']}] {path['user_id']}: {path['title']} "
                f"(risk {path['score']})"
            )

    if args.output:
        output_path = _resolve_output_path(args.output, args.format, scan.scan_id)
        _write_scan_output(args.format, output_path, scan, findings, groups, compliance)
        print(f"\n{args.format.upper()} report written to {output_path}")

    if _threshold_breached(findings, args.fail_on):
        print(
            f"Policy gate failed: finding at or above '{args.fail_on}' severity detected.",
            file=sys.stderr,
        )
        return 3
    return 0


def cmd_info(_args: argparse.Namespace) -> int:
    root = _get_project_root()
    categories, entity_types, compliance, rules_by_category = _load_infrastructure(root)

    print(f"\nSAP Security Posture Analyzer v{__version__}")
    print("=" * 48)
    print(f"Categories: {', '.join(categories.all_ids())}")
    print(f"Entity types: {', '.join(entity_types.all_ids())}")
    print(f"Frameworks: {', '.join(compliance.all_enabled_frameworks())}")
    print("Rules by category:")
    for category in categories.all_ids():
        print(f"  {category}: {len(rules_by_category.get(category, []))}")
    print(f"Analyzers: {', '.join(ANALYZER_CLASSES)}")
    print("Exports: JSON, HTML, SARIF 2.1.0")
    return 0


def cmd_validate_rules(_args: argparse.Namespace) -> int:
    """Validate every YAML rule through the production loader."""
    root = _get_project_root()
    yaml_files = sorted((root / "rules").rglob("*.yaml"))
    _, _, _, rules_by_category = _load_infrastructure(root)
    loaded_rules = [rule for rules in rules_by_category.values() for rule in rules]

    print(f"Validated {len(loaded_rules)} of {len(yaml_files)} rule files.")
    if len(loaded_rules) != len(yaml_files):
        print(
            "Rule validation failed. Re-run with --verbose for loader diagnostics.",
            file=sys.stderr,
        )
        return 1

    seen = set()
    for rule in loaded_rules:
        if rule.id in seen:
            print(f"Duplicate rule id: {rule.id}", file=sys.stderr)
            return 1
        seen.add(rule.id)
    print("All rules are valid, uniquely identified, and compliance mappings were loaded.")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    """Compare two JSON scan reports for new, resolved, and persistent risk."""
    try:
        baseline = load_scan_document(args.baseline)
        current = load_scan_document(args.current)
        diff = compare_scan_documents(baseline, current)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    summary = diff["summary"]
    print("SAP Security Drift Summary")
    print("=" * 32)
    print(f"New findings:        {summary['new']}")
    print(f"Resolved findings:   {summary['resolved']}")
    print(f"Persistent findings: {summary['persistent']}")
    print(f"Severity changes:    {summary['severity_changed']}")
    print(f"Net change:          {summary['net_change']:+d}")

    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        if args.format == "markdown":
            output_path.write_text(render_markdown_diff(diff), encoding="utf-8")
        else:
            output_path.write_text(json.dumps(diff, indent=2), encoding="utf-8")
        print(f"Diff report written to {output_path}")

    if args.fail_on_new and summary["new"] > 0:
        print("Policy gate failed: new findings were introduced.", file=sys.stderr)
        return 3
    return 0


def _emit_json_or_print(payload: dict, output: str | None = None) -> None:
    rendered = json.dumps(payload, indent=2, default=str)
    if output:
        path = Path(output).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered, encoding="utf-8")
        print(f"Wrote {path}")
    else:
        print(rendered)


def cmd_rules(args: argparse.Namespace) -> int:
    root = _get_project_root()
    action = args.rules_action
    if action == "lint":
        report = lint_rule_documents(root / "rules")
        _, _, _, rules_by_category = _load_infrastructure(root)
        report["production_loader_rules"] = sum(len(items) for items in rules_by_category.values())
        _emit_json_or_print(report, args.output)
        return 1 if report["errors"] else 0

    if action == "coverage":
        _, _, _, rules_by_category = _load_infrastructure(root)
        rules = [rule for items in rules_by_category.values() for rule in items]
        report = build_rule_coverage(rules)
        _emit_json_or_print(report, args.output)
        return 0

    if action == "diff":
        report = diff_rule_packs(
            Path(args.baseline_dir).expanduser().resolve(),
            Path(args.candidate_dir).expanduser().resolve(),
        )
        _emit_json_or_print(report, args.output)
        return 3 if args.fail_on_unversioned and report["summary"]["changed_without_version_bump"] else 0

    if action == "test":
        _, _, compliance, rules_by_category = _load_infrastructure(root)
        analyzers = _build_analyzers(rules_by_category, "")
        connector = MockSAPConnector(
            data_dir=Path(args.data).expanduser().resolve() if args.data else None
        )
        result = connector.collect()
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = SQLiteRepository(Path(tmpdir) / "rules-test.db")
            repo.initialize()
            try:
                scan = ScanEngine(analyzers, repo, compliance).run_scan(
                    result.data_store,
                    source_label="rule-pack-test",
                    connector_manifest=result.manifest.to_dict(),
                )
                findings = repo.get_findings_for_scan(scan.scan_id)
            finally:
                repo.close()
        expected = {
            rule.id
            for rules in rules_by_category.values()
            for rule in rules
            if rule.enabled and not rule.deprecated
        }
        triggered = {finding.rule_id for finding in findings}
        report = {
            "enabled_rules": len(expected),
            "triggered_rules": len(triggered & expected),
            "untriggered_rules": sorted(expected - triggered),
            "unexpected_rule_ids": sorted(triggered - expected),
            "findings": len(findings),
            "scan_status": scan.status.value,
        }
        _emit_json_or_print(report, args.output)
        return 1 if args.require_all_triggered and report["untriggered_rules"] else 0

    raise ValueError(f"Unsupported rules action: {action}")



def cmd_verify_manifest(args: argparse.Namespace) -> int:
    """Verify the canonical evidence-manifest digest and optional HMAC seal."""
    try:
        document = json.loads(Path(args.report).expanduser().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: unable to read report: {exc}", file=sys.stderr)
        return 2
    manifest = (
        (document.get("summary", {}) or {}).get("evidence_manifest")
        or document.get("evidence_manifest")
    )
    if not isinstance(manifest, dict):
        print("error: report does not contain an evidence manifest", file=sys.stderr)
        return 2
    key = os.environ.get(args.key_env) if args.key_env else None
    result = verify_evidence_manifest(manifest, signing_key=key)
    _emit_json_or_print(result, args.output)
    if result["signed"] and not result["signature_checked"]:
        print(
            f"error: manifest is signed; set {args.key_env} to verify the HMAC seal",
            file=sys.stderr,
        )
        return 2
    return 0 if result["valid"] else 3

def cmd_graph(args: argparse.Namespace) -> int:
    try:
        store, manifest = _collect_store(args)
    except Exception as exc:
        print(f"error: failed to collect input data: {exc}", file=sys.stderr)
        return 2
    graph = build_authorization_graph(store)
    payload = graph.to_dict(max_nodes=args.max_nodes, max_edges=args.max_edges)
    payload["connector_manifest"] = manifest.to_dict()
    if args.user:
        payload["user"] = args.user
        payload["user_entitlements"] = graph.user_entitlements(args.user, limit=args.limit)
    _emit_json_or_print(payload, args.output)
    return 0


def cmd_workflow(args: argparse.Namespace) -> int:
    db_path = Path(args.db).expanduser().resolve() if args.db else _default_db_path()
    repo = SQLiteRepository(db_path)
    repo.initialize()
    try:
        finding = repo.update_workflow(
            args.finding_id,
            args.actor,
            state=args.state,
            owner=args.owner,
            due_date=args.due_date,
            ticket_reference=args.ticket,
            mitigation=args.mitigation,
            exception_justification=args.exception_justification,
            exception_expires_at=args.exception_expires_at,
            approved_by=args.approved_by,
            resolution_verified=args.verify_resolution,
            note=args.note,
        )
        events = repo.get_workflow_events(args.finding_id)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        repo.close()
    _emit_json_or_print({"finding": finding.to_dict(), "workflow_events": events}, args.output)
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    root = _get_project_root()
    _, _, compliance, rules_by_category = _load_infrastructure(root)
    analyzers = _build_analyzers(rules_by_category, args.analyzer)
    durations = []
    peak_memory = []
    finding_counts = []
    finding_sets: list[tuple[str, ...]] = []
    dataset_fingerprints: list[str] = []
    graph_sizes = []
    for iteration in range(args.runs):
        store, manifest = _collect_store(args)
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = SQLiteRepository(Path(tmpdir) / f"benchmark-{iteration}.db")
            repo.initialize()
            tracemalloc.start()
            started = time.perf_counter()
            try:
                scan = ScanEngine(analyzers, repo, compliance).run_scan(
                    store,
                    source_label=f"benchmark-{iteration + 1}",
                    connector_manifest=manifest.to_dict(),
                )
                findings = repo.get_findings_for_scan(scan.scan_id)
            finally:
                duration = (time.perf_counter() - started) * 1000
                _, peak = tracemalloc.get_traced_memory()
                tracemalloc.stop()
                repo.close()
        durations.append(duration)
        peak_memory.append(peak / (1024 * 1024))
        finding_counts.append(scan.findings_summary.get("total", 0))
        finding_sets.append(tuple(sorted(finding_fingerprint(item) for item in findings)))
        dataset_fingerprints.append(scan.input_fingerprint)
        graph_sizes.append(scan.findings_summary.get("authorization_graph", {}))
    ordered = sorted(durations)
    p95_index = min(len(ordered) - 1, max(0, int(round(0.95 * len(ordered) + 0.5)) - 1))
    report = {
        "runs": args.runs,
        "duration_ms": {
            "min": round(min(durations), 2),
            "median": round(statistics.median(durations), 2),
            "p95": round(ordered[p95_index], 2),
            "max": round(max(durations), 2),
        },
        "peak_memory_mib": {
            "median": round(statistics.median(peak_memory), 2),
            "max": round(max(peak_memory), 2),
        },
        "finding_counts": finding_counts,
        "deterministic_finding_count": len(set(finding_counts)) == 1,
        "deterministic_finding_set": len(set(finding_sets)) == 1,
        "deterministic_dataset_fingerprint": len(set(dataset_fingerprints)) == 1,
        "dataset_fingerprint": dataset_fingerprints[-1] if dataset_fingerprints else "",
        "authorization_graph": graph_sizes[-1] if graph_sizes else {},
    }
    _emit_json_or_print(report, args.output)
    return 0


def _add_connector_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--connector", choices=["file", "mock", "scheduled", "odata"], default="file",
        help="Read-only data connector",
    )
    parser.add_argument(
        "--data", "--input", dest="data",
        help="Export directory, scheduled-drop root, or optional mock-data directory",
    )
    parser.add_argument("--source-system", default="", help="Source SAP system identifier")
    parser.add_argument("--client", default="", help="SAP client identifier")
    parser.add_argument("--connector-config", help="JSON configuration file for the OData connector")
    parser.add_argument("--schedule-pattern", default="*", help="Scheduled export directory glob")
    parser.add_argument("--completion-marker", default=".complete", help="Required scheduled-export marker")
    parser.add_argument(
        "--force-table", default=None, metavar="TABLE",
        help="Force all tabular files to a canonical SAP table type",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sap-analyzer",
        description="SAP Security Posture Analyzer — risk-based SAP security assessment",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose logging")
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    scan_parser = subparsers.add_parser("scan", help="Run a security scan")
    _add_connector_arguments(scan_parser)
    scan_parser.add_argument(
        "--analyzer", default="",
        help="Comma-separated analyzer names (default: all)",
    )
    scan_parser.add_argument("--output", "-o", help="Output file or directory")
    scan_parser.add_argument(
        "--format", "-f", choices=["json", "html", "sarif"], default="json",
        help="Report format",
    )
    scan_parser.add_argument("--label", default="", help="Human-readable scan label")
    scan_parser.add_argument("--db", help="SQLite history database path")
    scan_parser.add_argument(
        "--fail-on", choices=["none", "critical", "high", "medium", "low", "info"],
        default="none", help="Return exit code 3 when this severity or higher is found",
    )
    subparsers.add_parser("info", help="Show analyzer capabilities")
    subparsers.add_parser("validate-rules", help="Validate all YAML detection rules")

    verify_parser = subparsers.add_parser(
        "verify-manifest", help="Verify a JSON report evidence-manifest integrity seal"
    )
    verify_parser.add_argument("--report", required=True, help="JSON scan report")
    verify_parser.add_argument(
        "--key-env", default="SAP_SECURITY_ANALYZER_MANIFEST_SIGNING_KEY",
        help="Environment variable containing the HMAC verification key",
    )
    verify_parser.add_argument("--output", "-o")

    diff_parser = subparsers.add_parser("diff", help="Compare two JSON scan reports")
    diff_parser.add_argument("--baseline", required=True, help="Baseline JSON report")
    diff_parser.add_argument("--current", required=True, help="Current JSON report")
    diff_parser.add_argument("--output", "-o", help="Write a detailed diff report")
    diff_parser.add_argument(
        "--format", choices=["json", "markdown"], default="json",
        help="Diff output format",
    )
    diff_parser.add_argument(
        "--fail-on-new", action="store_true",
        help="Return exit code 3 when the current scan introduces new findings",
    )

    rules_parser = subparsers.add_parser("rules", help="Rule-pack engineering commands")
    rules_sub = rules_parser.add_subparsers(dest="rules_action", required=True)
    rules_lint = rules_sub.add_parser("lint", help="Validate schema and content-quality metadata")
    rules_lint.add_argument("--output", "-o")
    rules_lint.add_argument("--format", choices=["json"], default="json")
    rules_coverage = rules_sub.add_parser("coverage", help="Report rule, table, entity, and control coverage")
    rules_coverage.add_argument("--output", "-o")
    rules_coverage.add_argument("--format", choices=["json"], default="json")
    rules_diff = rules_sub.add_parser("diff", help="Compare two rule packs")
    rules_diff.add_argument("--baseline-dir", required=True)
    rules_diff.add_argument("--candidate-dir", required=True)
    rules_diff.add_argument("--output", "-o")
    rules_diff.add_argument("--fail-on-unversioned", action="store_true")
    rules_test = rules_sub.add_parser("test", help="Execute every rule against the synthetic landscape")
    rules_test.add_argument("--data", help="Optional alternative synthetic dataset")
    rules_test.add_argument("--output", "-o")
    rules_test.add_argument("--format", choices=["json"], default="json")
    rules_test.add_argument("--require-all-triggered", action="store_true")

    graph_parser = subparsers.add_parser("graph", help="Build and export the authorization graph")
    _add_connector_arguments(graph_parser)
    graph_parser.add_argument("--user", help="Include evidence paths for one user")
    graph_parser.add_argument("--limit", type=int, default=25)
    graph_parser.add_argument("--max-nodes", type=int, default=5000)
    graph_parser.add_argument("--max-edges", type=int, default=10000)
    graph_parser.add_argument("--output", "-o")
    graph_parser.add_argument("--format", choices=["json"], default="json")

    workflow_parser = subparsers.add_parser("workflow", help="Update finding ownership and remediation state")
    workflow_parser.add_argument("--finding-id", required=True)
    workflow_parser.add_argument("--actor", required=True)
    workflow_parser.add_argument("--db")
    workflow_parser.add_argument(
        "--state", choices=[state.value for state in LifecycleState],
    )
    workflow_parser.add_argument("--owner")
    workflow_parser.add_argument("--due-date", help="ISO-8601 due date/time")
    workflow_parser.add_argument("--ticket")
    workflow_parser.add_argument("--mitigation")
    workflow_parser.add_argument("--exception-justification")
    workflow_parser.add_argument("--exception-expires-at", help="ISO-8601 expiry")
    workflow_parser.add_argument("--approved-by")
    workflow_parser.add_argument("--verify-resolution", action="store_true")
    workflow_parser.add_argument("--note")
    workflow_parser.add_argument("--output", "-o")
    workflow_parser.add_argument("--format", choices=["json"], default="json")

    benchmark_parser = subparsers.add_parser("benchmark", help="Measure scan time, memory, and determinism")
    _add_connector_arguments(benchmark_parser)
    benchmark_parser.set_defaults(connector="mock")
    benchmark_parser.add_argument("--runs", type=int, default=5)
    benchmark_parser.add_argument("--analyzer", default="")
    benchmark_parser.add_argument("--output", "-o")
    benchmark_parser.add_argument("--format", choices=["json"], default="json")
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    handlers = {
        "scan": cmd_scan,
        "info": cmd_info,
        "validate-rules": cmd_validate_rules,
        "verify-manifest": cmd_verify_manifest,
        "diff": cmd_diff,
        "rules": cmd_rules,
        "graph": cmd_graph,
        "workflow": cmd_workflow,
        "benchmark": cmd_benchmark,
    }
    handler = handlers.get(args.command)
    if handler is None:
        parser.print_help()
        raise SystemExit(0)
    raise SystemExit(handler(args))


if __name__ == "__main__":
    main()
