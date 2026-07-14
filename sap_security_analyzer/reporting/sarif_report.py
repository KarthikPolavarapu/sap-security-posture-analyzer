"""SARIF 2.1.0 export for CI/CD and security-platform ingestion."""

from __future__ import annotations

import json
from typing import Iterable
from urllib.parse import quote

from sap_security_analyzer.model.finding import Finding
from sap_security_analyzer.model.finding_identity import finding_fingerprint


def _level(finding: Finding) -> str:
    if finding.severity.value in {"critical", "high"}:
        return "error"
    if finding.severity.value == "medium":
        return "warning"
    return "note"


def generate_sarif_report(findings: Iterable[Finding], version: str = "2.0.0") -> dict:
    """Return a SARIF 2.1.0 document for a collection of findings."""
    findings_list = list(findings)
    rules: dict[str, dict] = {}
    results: list[dict] = []

    for finding in findings_list:
        if finding.rule_id not in rules:
            rules[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.rule_id.replace("-", "_"),
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "help": {
                    "text": finding.remediation.summary,
                    "markdown": "\n".join(
                        [f"**Remediation:** {finding.remediation.summary}"]
                        + [f"- {step}" for step in finding.remediation.steps]
                    ),
                },
                "properties": {
                    "category": finding.category,
                    "severity": finding.severity.value,
                    "tags": list(finding.tags),
                    "complianceControls": [
                        f"{c.framework}:{c.control_id}"
                        for c in finding.compliance.controls
                    ],
                },
            }

        entity_uri = (
            f"sap://{quote(finding.subject.entity_type, safe='')}/"
            f"{quote(finding.subject.entity_id, safe='')}"
        )
        results.append({
            "ruleId": finding.rule_id,
            "level": _level(finding),
            "message": {"text": finding.title},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": entity_uri,
                        "description": {"text": "Logical SAP security entity"},
                    }
                },
                "logicalLocations": [{
                    "name": finding.subject.entity_id,
                    "kind": finding.subject.entity_type,
                    "fullyQualifiedName": (
                        f"{finding.subject.entity_type}:{finding.subject.entity_id}"
                    ),
                }],
            }],
            "partialFingerprints": {
                "sapSecurityFinding/v1": finding_fingerprint(finding),
            },
            "properties": {
                "findingId": finding.finding_id,
                "category": finding.category,
                "severity": finding.severity.value,
                "riskScore": finding.risk.score,
                "priority": finding.risk.priority,
                "riskFactors": list(finding.risk.factors),
                "evidence": finding.evidence.facts,
                "sourceTables": list(finding.evidence.source_tables),
                "evidenceLineage": finding.evidence.lineage.to_dict(),
                "lifecycle": finding.to_dict()["lifecycle"],
                "remediation": finding.remediation.summary,
                "compliance": [
                    {
                        "framework": c.framework,
                        "controlId": c.control_id,
                        "controlName": c.control_name,
                    }
                    for c in finding.compliance.controls
                ],
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SAP Security Posture Analyzer",
                    "informationUri": "https://github.com/KarthikPolavarapu/sap-security-posture-analyzer",
                    "semanticVersion": version,
                    "rules": list(rules.values()),
                }
            },
            "results": results,
            "automationDetails": {"id": "sap-security-posture-scan"},
        }],
    }
