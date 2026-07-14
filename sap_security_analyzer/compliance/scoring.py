"""Evidence-aware compliance posture calculation."""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from sap_security_analyzer.compliance.loader import ComplianceRegistry
from sap_security_analyzer.model.finding import Finding
from sap_security_analyzer.model.rule import Rule

_OPEN_STATES = {"open", "acknowledged", "in_progress"}


def build_compliance_posture(
    findings: Iterable[Finding],
    evaluated_rules: Iterable[Rule],
    registry: ComplianceRegistry,
) -> dict[str, dict]:
    """Calculate PASS/FAIL/UNTESTED using evaluated rule mappings.

    A mapped, successfully evaluated rule with no open findings is a PASS. A
    control is UNTESTED only when no evaluated rule maps to it. This avoids the
    common error of trying to infer test coverage from findings alone.
    """
    findings_list = list(findings)
    rules_list = [rule for rule in evaluated_rules if rule.enabled]

    mapped_rules: dict[tuple[str, str], set[str]] = defaultdict(set)
    for rule in rules_list:
        for mapping in rule.compliance:
            mapped_rules[(mapping.framework, mapping.control_id)].add(rule.id)

    failed_rules: set[str] = set()
    finding_counts: dict[tuple[str, str], int] = defaultdict(int)
    for finding in findings_list:
        if finding.lifecycle.state.value in _OPEN_STATES:
            failed_rules.add(finding.rule_id)
        for control in finding.compliance.controls:
            finding_counts[(control.framework, control.control_id)] += 1

    result: dict[str, dict] = {}
    for framework_id in registry.all_enabled_frameworks():
        catalog = registry.get_catalog(framework_id)
        if catalog is None:
            continue

        controls = []
        passed = failed = untested = 0
        for control in catalog.applicable_controls:
            rule_ids = sorted(mapped_rules.get((framework_id, control.id), set()))
            if not rule_ids:
                status = "untested"
                untested += 1
            elif failed_rules.intersection(rule_ids):
                status = "fail"
                failed += 1
            else:
                status = "pass"
                passed += 1

            controls.append({
                "id": control.id,
                "name": control.name,
                "category": control.category,
                "status": status,
                "mapped_rule_ids": rule_ids,
                "finding_count": finding_counts.get((framework_id, control.id), 0),
            })

        tested = passed + failed
        applicable = len(catalog.applicable_controls)
        result[framework_id] = {
            "name": catalog.name,
            "version": catalog.version,
            "total_applicable": applicable,
            "tested": tested,
            "passed": passed,
            "failed": failed,
            "untested": untested,
            "score": round((passed / tested * 100.0) if tested else 0.0, 1),
            "coverage": round((tested / applicable * 100.0) if applicable else 0.0, 1),
            "controls": controls,
        }

    return result
