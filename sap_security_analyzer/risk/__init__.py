"""Contextual risk scoring and attack-path correlation."""

from sap_security_analyzer.risk.correlation import AttackPath, correlate_attack_paths
from sap_security_analyzer.risk.scoring import (
    assess_finding,
    build_scan_risk_summary,
    enrich_findings_with_risk,
)

__all__ = [
    "AttackPath",
    "assess_finding",
    "build_scan_risk_summary",
    "correlate_attack_paths",
    "enrich_findings_with_risk",
]
