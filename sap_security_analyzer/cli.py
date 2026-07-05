"""CLI entry point for the SAP Security Posture Analyzer."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from sap_security_analyzer.compliance.loader import ComplianceRegistry
from sap_security_analyzer.engine.rule_loader import load_rules
from sap_security_analyzer.engine.scanner import ScanEngine
from sap_security_analyzer.model.finding_group import group_findings_by_rule
from sap_security_analyzer.model.registry import CategoryRegistry, EntityTypeRegistry
from sap_security_analyzer.parsers.data_store import DataStore
from sap_security_analyzer.persistence.repository import SQLiteRepository

from sap_security_analyzer.analyzers.user_security import UserSecurityAnalyzer
from sap_security_analyzer.analyzers.sod_analyzer import SoDAnalyzer
from sap_security_analyzer.analyzers.critical_access import CriticalAccessAnalyzer
from sap_security_analyzer.analyzers.role_design import RoleDesignAnalyzer
from sap_security_analyzer.analyzers.system_config import SystemConfigAnalyzer


# All built-in analyzers
ANALYZER_CLASSES = {
    "user_security": UserSecurityAnalyzer,
    "sod": SoDAnalyzer,
    "critical_access": CriticalAccessAnalyzer,
    "role_design": RoleDesignAnalyzer,
    "system_config": SystemConfigAnalyzer,
}


def _get_project_root() -> Path:
    """Find the project root (where registries/, rules/, compliance/ live)."""
    # Try relative to this file
    pkg_dir = Path(__file__).parent
    project_root = pkg_dir.parent
    if (project_root / "registries").exists():
        return project_root
    # Fallback: current working directory
    cwd = Path.cwd()
    if (cwd / "registries").exists():
        return cwd
    return project_root


def cmd_scan(args: argparse.Namespace) -> None:
    """Execute a security scan."""
    root = _get_project_root()
    data_dir = Path(args.data)

    # Load registries
    cats = CategoryRegistry.load(root / "registries" / "categories.yaml")
    ets = EntityTypeRegistry.load(root / "registries" / "entity_types.yaml")
    cr = ComplianceRegistry.load(root / "compliance")

    # Load rules
    rules_by_cat = load_rules(root / "rules", cats, ets, cr)
    total_rules = sum(len(r) for r in rules_by_cat.values())
    print(f"Loaded {total_rules} rules across {len(rules_by_cat)} categories")

    # Load data
    force_table = getattr(args, "force_table", None)
    if force_table:
        print(f"Loading data from {data_dir} (forcing table: {force_table})...")
    else:
        print(f"Loading data from {data_dir}...")
    store = DataStore.load_from_directory(data_dir, force_table=force_table)
    meta = store.snapshot_metadata
    print(f"Tables loaded: {', '.join(meta.tables_present)}")
    if meta.tables_missing:
        print(f"Tables missing: {', '.join(meta.tables_missing)}")

    # Build analyzers
    selected = args.analyzer.split(",") if args.analyzer else list(ANALYZER_CLASSES.keys())
    analyzers = []
    for name in selected:
        name = name.strip()
        if name in ANALYZER_CLASSES:
            cls = ANALYZER_CLASSES[name]
            rules = rules_by_cat.get(name, [])
            analyzers.append(cls(rules=rules))
        else:
            print(f"Warning: unknown analyzer '{name}', skipping")

    # Initialize persistence
    db_path = data_dir / "scans.db"
    repo = SQLiteRepository(db_path)
    repo.initialize()

    # Run scan
    engine = ScanEngine(analyzers, repo, cr)
    print(f"\nRunning scan with {len(analyzers)} analyzers...")
    scan = engine.run_scan(store, source_label=args.label or "")

    # Display results
    findings = repo.get_findings_for_scan(scan.scan_id)
    groups = group_findings_by_rule(findings)

    print(f"\n{'='*60}")
    print(f"  SCAN COMPLETE — {scan.status.value.upper()}")
    print(f"{'='*60}")
    print(f"  Scan ID:  {scan.scan_id}")
    print(f"  Findings: {len(findings)}")
    print(f"  Severity: {scan.findings_summary.get('by_severity', {})}")
    print(f"{'='*60}\n")

    for group in groups:
        sev = group.severity.value.upper()
        print(f"  [{sev:8s}] {group.rule_id}: {group.rule_title}")
        print(f"             {group.total_count} finding(s) | {group.category}")
        if group.state_summary:
            states = ", ".join(f"{k}: {v}" for k, v in group.state_summary.items())
            print(f"             States: {states}")
        print()

    # Generate report if requested
    if args.output:
        output_path = Path(args.output)
        if args.format == "json":
            data = {
                "scan_id": scan.scan_id,
                "status": scan.status.value,
                "started_at": scan.started_at.isoformat(),
                "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
                "summary": scan.findings_summary,
                "findings": [f.to_dict() for f in findings],
            }
            with open(output_path, "w") as f:
                json.dump(data, f, indent=2, default=str)
            print(f"JSON report written to {output_path}")
        elif args.format == "html":
            from sap_security_analyzer.reporting.html_report import generate_html_report
            html = generate_html_report(scan, findings, groups, cr)
            with open(output_path, "w") as f:
                f.write(html)
            print(f"HTML report written to {output_path}")

    repo.close()


def cmd_info(args: argparse.Namespace) -> None:
    """Show information about the analyzer setup."""
    root = _get_project_root()

    cats = CategoryRegistry.load(root / "registries" / "categories.yaml")
    ets = EntityTypeRegistry.load(root / "registries" / "entity_types.yaml")
    cr = ComplianceRegistry.load(root / "compliance")
    rules_by_cat = load_rules(root / "rules", cats, ets, cr)

    print(f"\nSAP Security Posture Analyzer v1.0.0")
    print(f"{'='*40}")
    print(f"\nCategories: {', '.join(cats.all_ids())}")
    print(f"Entity types: {', '.join(ets.all_ids())}")
    print(f"Frameworks: {', '.join(cr.all_enabled_frameworks())}")
    print(f"\nRules by category:")
    for cat in cats.all_ids():
        rules = rules_by_cat.get(cat, [])
        print(f"  {cat}: {len(rules)} rules")
    print(f"\nAnalyzers: {', '.join(ANALYZER_CLASSES.keys())}")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="sap-analyzer",
        description="SAP Security Posture Analyzer — automated security assessment",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose logging")
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # scan command
    scan_parser = subparsers.add_parser("scan", help="Run a security scan")
    scan_parser.add_argument("--data", required=True, help="Path to data directory")
    scan_parser.add_argument("--analyzer", default="", help="Comma-separated analyzer names (default: all)")
    scan_parser.add_argument("--output", "-o", help="Output file path")
    scan_parser.add_argument("--format", "-f", choices=["json", "html"], default="json", help="Output format")
    scan_parser.add_argument("--label", default="", help="Source label for the scan")
    scan_parser.add_argument(
        "--force-table",
        default=None,
        metavar="TABLE",
        help="Force all files to be treated as this SAP table (bypasses auto-detection)",
    )

    # info command
    subparsers.add_parser("info", help="Show analyzer configuration")

    args = parser.parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
    else:
        logging.basicConfig(level=logging.WARNING)

    if args.command == "scan":
        cmd_scan(args)
    elif args.command == "info":
        cmd_info(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
