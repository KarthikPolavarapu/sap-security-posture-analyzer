"""FindingGroup — computed presentation view, never persisted.

Per FINDINGS_SCHEMA.md §3: grouping is a view, not a stored object.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from sap_security_analyzer.model.enums import Severity
from sap_security_analyzer.model.finding import Finding


@dataclass
class FindingGroup:
    """Computed group of findings sharing the same rule_id.

    Used by dashboards and reports. Never enters persistence.
    """
    rule_id: str
    rule_title: str
    severity: Severity
    category: str
    subcategory: str = ""
    total_count: int = 0
    state_summary: dict[str, int] = field(default_factory=dict)
    member_ids: list[str] = field(default_factory=list)
    remediation_summary: str = ""

    @classmethod
    def from_findings(cls, findings: list[Finding]) -> FindingGroup:
        """Build a group from a list of findings sharing the same rule_id."""
        if not findings:
            raise ValueError("Cannot create FindingGroup from empty list")

        first = findings[0]
        states = Counter(f.lifecycle.state.value for f in findings)

        return cls(
            rule_id=first.rule_id,
            rule_title=first.title.split(" — ")[0] if " — " in first.title else first.title,
            severity=first.severity,
            category=first.category,
            subcategory=first.subcategory,
            total_count=len(findings),
            state_summary=dict(states),
            member_ids=[f.finding_id for f in findings],
            remediation_summary=first.remediation.summary,
        )


def group_findings_by_rule(findings: list[Finding]) -> list[FindingGroup]:
    """Group a list of findings by rule_id, sorted by severity descending."""
    by_rule: dict[str, list[Finding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    groups = [FindingGroup.from_findings(fs) for fs in by_rule.values()]
    groups.sort(key=lambda g: g.severity.sort_order, reverse=True)
    return groups
