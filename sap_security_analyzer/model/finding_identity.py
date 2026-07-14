"""Stable finding identities shared by drift, SARIF, and workflow persistence."""

from __future__ import annotations

import hashlib
import json
from typing import Any

_DYNAMIC_FACT_KEYS = {
    "severity_score",
    "risk_score",
    "scan_id",
    "snapshot_ts",
    "event_timestamp",
    "success_timestamp",
    "use_timestamp",
}


def normalized_facts(facts: dict[str, Any] | None) -> dict[str, Any]:
    """Remove scan-local values while preserving the security condition identity."""
    return {
        key: value
        for key, value in (facts or {}).items()
        if key not in _DYNAMIC_FACT_KEYS
    }


def finding_fingerprint_from_dict(finding: dict[str, Any]) -> str:
    """Create a deterministic identity for the same finding across scans."""
    subject = finding.get("subject", {}) or {}
    evidence = finding.get("evidence", {}) or {}
    material = {
        "rule_id": finding.get("rule_id", ""),
        "entity_type": subject.get("entity_type", ""),
        "entity_id": subject.get("entity_id", ""),
        "facts": normalized_facts(evidence.get("facts", {}) or {}),
    }
    encoded = json.dumps(
        material,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def finding_fingerprint(finding: Any) -> str:
    """Create a stable fingerprint from a Finding-like object."""
    return finding_fingerprint_from_dict(finding.to_dict())
