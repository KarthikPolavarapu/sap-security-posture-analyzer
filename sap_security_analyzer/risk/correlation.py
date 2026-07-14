"""Cross-finding correlation that identifies toxic SAP access chains."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable

from sap_security_analyzer.model.finding import Finding
from sap_security_analyzer.parsers.data_store import DataStore
from sap_security_analyzer.risk.authorization_graph import build_authorization_graph


@dataclass(frozen=True)
class AttackPath:
    """A correlated chain of independent findings affecting one SAP identity."""

    attack_path_id: str
    user_id: str
    score: float
    priority: str
    pattern: str
    title: str
    narrative: str
    categories: tuple[str, ...]
    rule_ids: tuple[str, ...]
    finding_ids: tuple[str, ...]
    recommended_action: str
    authorization_paths: tuple[dict, ...] = ()

    def to_dict(self) -> dict:
        return {
            "attack_path_id": self.attack_path_id,
            "user_id": self.user_id,
            "score": self.score,
            "priority": self.priority,
            "pattern": self.pattern,
            "title": self.title,
            "narrative": self.narrative,
            "categories": list(self.categories),
            "rule_ids": list(self.rule_ids),
            "finding_ids": list(self.finding_ids),
            "recommended_action": self.recommended_action,
            "authorization_paths": list(self.authorization_paths),
        }


def _priority(score: float) -> str:
    if score >= 90:
        return "P0"
    if score >= 75:
        return "P1"
    if score >= 55:
        return "P2"
    return "P3"


def _pattern(categories: set[str]) -> tuple[str, str, str, str]:
    if {"user_security", "critical_access", "sod"}.issubset(categories):
        return (
            "identity_privilege_fraud_chain",
            "Compromisable identity with privileged and conflicting access",
            "A weakness in this identity can be chained into privileged system actions and conflicting business-process execution, creating both technical compromise and fraud exposure.",
            "Disable or contain the identity, remove unnecessary privileged transactions, and split conflicting business duties before restoring access.",
        )
    if {"sod", "critical_access"}.issubset(categories):
        return (
            "privileged_fraud_chain",
            "Privileged identity can execute an SoD fraud path",
            "The identity combines powerful SAP administration or execution access with a segregation-of-duties conflict, increasing the chance that controls can be bypassed or evidence altered.",
            "Remove either side of the SoD conflict and independently review all privileged transactions assigned to the identity.",
        )
    if {"user_security", "critical_access"}.issubset(categories):
        return (
            "identity_to_privilege",
            "Weak identity controls expose privileged SAP access",
            "An account-security weakness is directly connected to privileged SAP transactions or authorizations, creating a plausible initial-access-to-control-plane path.",
            "Lock or harden the account immediately, rotate credentials, and revalidate every privileged role assignment.",
        )
    return (
        "identity_to_business_fraud",
        "Weak identity controls expose conflicting business access",
        "An account-security weakness affects an identity that can perform incompatible business functions, increasing the impact of credential compromise or misuse.",
        "Harden the identity and separate the conflicting business responsibilities using least-privilege roles and workflow approvals.",
    )


def correlate_attack_paths(
    findings: Iterable[Finding],
    data_store: DataStore | None = None,
    limit: int = 25,
) -> list[AttackPath]:
    """Correlate independent findings into user-centric attack paths.

    Role-level findings are projected onto assigned users when a DataStore is
    available, allowing role-design weaknesses to contribute context without
    creating synthetic persisted findings.
    """
    by_user: dict[str, list[Finding]] = defaultdict(list)
    role_to_users: dict[str, set[str]] = defaultdict(set)

    if data_store is not None:
        for assignment in data_store.user_role_assignments():
            role_to_users[assignment.role_name].add(assignment.user_id)

    for finding in findings:
        if finding.subject.entity_type == "user":
            by_user[finding.subject.entity_id].append(finding)
        elif finding.subject.entity_type == "role":
            for user_id in role_to_users.get(finding.subject.entity_id, set()):
                by_user[user_id].append(finding)

    graph = build_authorization_graph(data_store) if data_store is not None else None
    paths: list[AttackPath] = []
    for user_id, user_findings in by_user.items():
        material = [
            f for f in user_findings
            if f.risk.score >= 55 or f.severity.value in {"critical", "high"}
        ]
        categories = {f.category for f in material}
        relevant_security_categories = categories & {
            "user_security", "critical_access", "sod", "role_design"
        }

        # A correlation requires at least two independent security domains and
        # one of the supported toxic combinations.
        if len(relevant_security_categories) < 2:
            continue
        if not (
            {"sod", "critical_access"}.issubset(categories)
            or {"user_security", "critical_access"}.issubset(categories)
            or {"user_security", "sod"}.issubset(categories)
        ):
            continue

        pattern, title, narrative, action = _pattern(categories)
        unique_rules = sorted({f.rule_id for f in material})
        finding_ids = sorted({f.finding_id for f in material})
        max_risk = max(f.risk.score for f in material)
        score = round(min(100.0, max_risk + 6.0 + 4.0 * (len(categories) - 1) + min(8, len(unique_rules))), 1)
        digest = hashlib.sha256(
            f"{user_id}|{pattern}|{'|'.join(unique_rules)}".encode("utf-8")
        ).hexdigest()[:16]

        paths.append(AttackPath(
            attack_path_id=f"ap-{digest}",
            user_id=user_id,
            score=score,
            priority=_priority(score),
            pattern=pattern,
            title=title,
            narrative=narrative,
            categories=tuple(sorted(categories)),
            rule_ids=tuple(unique_rules),
            finding_ids=tuple(finding_ids),
            recommended_action=action,
            authorization_paths=tuple(graph.user_entitlements(user_id, limit=5)) if graph else (),
        ))

    paths.sort(key=lambda p: (p.score, len(p.rule_ids), p.user_id), reverse=True)
    return paths[:limit]
