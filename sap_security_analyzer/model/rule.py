"""Rule data model — loaded from YAML, consumed by analyzers.

Per RULE_FORMAT.md: rules are content, not code. This module defines
the in-memory representation after loading and validation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sap_security_analyzer.model.enums import Relevance, Severity


@dataclass(frozen=True)
class RuleComplianceMapping:
    """A single compliance control mapping on a rule."""
    framework: str
    control_id: str
    relevance: Relevance


@dataclass(frozen=True)
class RuleReference:
    """External reference (SAP Note, KB article)."""
    title: str
    url: str


@dataclass(frozen=True)
class RuleRemediation:
    """Remediation guidance template on a rule."""
    summary: str
    steps: tuple[str, ...] = ()
    references: tuple[RuleReference, ...] = ()
    estimated_effort: str = ""


@dataclass(frozen=True)
class FindingTemplate:
    """Template for rendering findings from matched entities."""
    title: str
    description_override: str = ""
    evidence_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class DeclarativeDetection:
    """Declarative detection: single-source Boolean filter."""
    source: str       # canonical accessor name from DataStore
    expression: str   # closed-grammar Boolean expression


@dataclass(frozen=True)
class PluginDetection:
    """Plugin detection: cross-source, joins, graph traversal."""
    module: str
    class_name: str
    config: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Rule:
    """A loaded, validated detection rule."""
    id: str
    version: str
    enabled: bool
    title: str
    description: str
    severity: Severity
    category: str
    applies_to: str              # entity type
    required_tables: tuple[str, ...]

    detection: DeclarativeDetection | PluginDetection

    finding_template: FindingTemplate
    remediation: RuleRemediation

    subcategory: str = ""
    severity_score: float | None = None
    params: dict[str, Any] = field(default_factory=dict)
    compliance: tuple[RuleComplianceMapping, ...] = ()
    references: tuple[RuleReference, ...] = ()
    tags: tuple[str, ...] = ()
    data_sources: tuple[str, ...] = ()
    minimum_sap_release: str = ""
    confidence: float = 0.8
    false_positive_guidance: str = ""
    owner: str = "security-engineering"
    deprecated: bool = False
    deprecation_note: str = ""
