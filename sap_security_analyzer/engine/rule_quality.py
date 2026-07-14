"""Rule-pack linting, coverage, testing, and diff utilities."""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

import yaml

from sap_security_analyzer.model.rule import Rule


def load_rule_documents(rules_dir: Path) -> dict[str, dict[str, Any]]:
    documents: dict[str, dict[str, Any]] = {}
    for path in sorted(rules_dir.rglob("*.yaml")):
        payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        rule_id = payload.get("id")
        if rule_id:
            payload["_path"] = str(path.relative_to(rules_dir))
            documents[rule_id] = payload
    return documents


def canonical_rule_hash(document: dict[str, Any]) -> str:
    payload = {key: value for key, value in document.items() if not key.startswith("_")}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def lint_rule_documents(rules_dir: Path) -> dict[str, Any]:
    documents = load_rule_documents(rules_dir)
    issues: list[dict[str, str]] = []
    seen_versions: Counter[str] = Counter()
    for rule_id, document in documents.items():
        seen_versions[str(document.get("version", ""))] += 1
        required_metadata = (
            "data_sources",
            "minimum_sap_release",
            "confidence",
            "false_positive_guidance",
            "owner",
            "deprecated",
        )
        for field in required_metadata:
            if field not in document:
                issues.append({"rule_id": rule_id, "level": "error", "message": f"Missing {field}"})
        if document.get("deprecated") and not document.get("deprecation_note"):
            issues.append({"rule_id": rule_id, "level": "error", "message": "Deprecated rule lacks deprecation_note"})
        if not document.get("remediation", {}).get("steps"):
            issues.append({"rule_id": rule_id, "level": "warning", "message": "No remediation steps"})
        if not document.get("compliance"):
            issues.append({"rule_id": rule_id, "level": "warning", "message": "No compliance mappings"})
    return {
        "rules": len(documents),
        "errors": sum(1 for issue in issues if issue["level"] == "error"),
        "warnings": sum(1 for issue in issues if issue["level"] == "warning"),
        "issues": issues,
        "versions": dict(seen_versions),
    }


def build_rule_coverage(rules: Iterable[Rule]) -> dict[str, Any]:
    rules = list(rules)
    categories = Counter(rule.category for rule in rules)
    tables = Counter(table for rule in rules for table in rule.required_tables)
    data_sources = Counter(source for rule in rules for source in rule.data_sources)
    entity_types = Counter(rule.applies_to for rule in rules)
    frameworks = Counter(mapping.framework for rule in rules for mapping in rule.compliance)
    controls: dict[str, set[str]] = defaultdict(set)
    for rule in rules:
        for mapping in rule.compliance:
            controls[mapping.framework].add(mapping.control_id)
    return {
        "total_rules": len(rules),
        "enabled_rules": sum(1 for rule in rules if rule.enabled),
        "deprecated_rules": sum(1 for rule in rules if rule.deprecated),
        "categories": dict(sorted(categories.items())),
        "required_tables": dict(sorted(tables.items())),
        "data_sources": dict(sorted(data_sources.items())),
        "entity_types": dict(sorted(entity_types.items())),
        "framework_mappings": dict(sorted(frameworks.items())),
        "unique_controls": {key: len(value) for key, value in sorted(controls.items())},
        "average_confidence": round(sum(rule.confidence for rule in rules) / len(rules), 3) if rules else 0.0,
    }


def diff_rule_packs(baseline_dir: Path, candidate_dir: Path) -> dict[str, Any]:
    baseline = load_rule_documents(baseline_dir)
    candidate = load_rule_documents(candidate_dir)
    baseline_ids = set(baseline)
    candidate_ids = set(candidate)
    added = sorted(candidate_ids - baseline_ids)
    removed = sorted(baseline_ids - candidate_ids)
    changed = []
    unchanged = []
    version_regressions = []
    for rule_id in sorted(baseline_ids & candidate_ids):
        before = baseline[rule_id]
        after = candidate[rule_id]
        if canonical_rule_hash(before) == canonical_rule_hash(after):
            unchanged.append(rule_id)
            continue
        changed.append({
            "rule_id": rule_id,
            "before_version": before.get("version"),
            "after_version": after.get("version"),
            "before_hash": canonical_rule_hash(before),
            "after_hash": canonical_rule_hash(after),
        })
        if before.get("version") == after.get("version"):
            version_regressions.append(rule_id)
    return {
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "unchanged": len(unchanged),
            "changed_without_version_bump": len(version_regressions),
        },
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
        "changed_without_version_bump": version_regressions,
    }
