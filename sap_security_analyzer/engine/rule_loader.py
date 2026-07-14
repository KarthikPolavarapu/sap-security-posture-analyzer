"""Rule loader — loads YAML rules, validates, and groups by category.

Per RULE_FORMAT.md: one rule per file, organized by category directory.
Validation at load time; invalid rules are logged and skipped.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from sap_security_analyzer.compliance.loader import ComplianceRegistry
from sap_security_analyzer.engine.expression import validate_expression
from sap_security_analyzer.model.enums import Relevance, Severity
from sap_security_analyzer.model.registry import CategoryRegistry, EntityTypeRegistry
from sap_security_analyzer.model.rule import (
    DeclarativeDetection,
    FindingTemplate,
    PluginDetection,
    Rule,
    RuleComplianceMapping,
    RuleRemediation,
    RuleReference,
)

logger = logging.getLogger(__name__)


class RuleLoadError(Exception):
    """Error loading a rule file."""
    pass


def load_rules(
    rules_dir: Path,
    categories: CategoryRegistry,
    entity_types: EntityTypeRegistry,
    compliance_registry: ComplianceRegistry,
) -> dict[str, list[Rule]]:
    """Load all rules from the rules directory, grouped by category.

    Returns: {category_id: [Rule, Rule, ...]}
    Rules that fail validation are logged and skipped.
    """
    rules_by_category: dict[str, list[Rule]] = {}
    seen_ids: set[str] = set()
    loaded = 0
    skipped = 0

    if not rules_dir.exists():
        logger.warning("Rules directory not found: %s", rules_dir)
        return rules_by_category

    for category_dir in sorted(rules_dir.iterdir()):
        if not category_dir.is_dir():
            continue

        for rule_file in sorted(category_dir.glob("*.yaml")):
            try:
                rule = _load_rule_file(
                    rule_file, categories, entity_types, compliance_registry, seen_ids
                )
                if rule:
                    rules_by_category.setdefault(rule.category, []).append(rule)
                    seen_ids.add(rule.id)
                    loaded += 1
            except RuleLoadError as e:
                logger.error("Skipping rule %s: %s", rule_file.name, e)
                skipped += 1
            except Exception as e:
                logger.error("Unexpected error loading %s: %s", rule_file.name, e)
                skipped += 1

    logger.info(
        "Loaded %d rules across %d categories (%d skipped)",
        loaded, len(rules_by_category), skipped,
    )
    return rules_by_category


def _load_rule_file(
    path: Path,
    categories: CategoryRegistry,
    entity_types: EntityTypeRegistry,
    compliance_registry: ComplianceRegistry,
    seen_ids: set[str],
) -> Rule | None:
    """Load and validate a single rule YAML file."""
    with open(path) as f:
        data = yaml.safe_load(f)

    if not data:
        raise RuleLoadError("Empty YAML file")

    schema_path = path.parents[1] / "schema.json"
    if schema_path.exists():
        import json
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        errors = sorted(Draft202012Validator(schema).iter_errors(data), key=lambda e: list(e.path))
        if errors:
            first = errors[0]
            location = ".".join(str(part) for part in first.path) or "<root>"
            raise RuleLoadError(f"JSON Schema violation at {location}: {first.message}")

    rule_id = data.get("id")
    if not rule_id:
        raise RuleLoadError("Missing 'id' field")

    if rule_id in seen_ids:
        raise RuleLoadError(f"Duplicate rule id: {rule_id}")

    # Required fields
    for field in ("version", "title", "description", "severity", "category",
                   "applies_to", "required_tables", "detection", "finding_template",
                   "remediation"):
        if field not in data:
            raise RuleLoadError(f"Missing required field: {field}")

    # Validate category
    category = data["category"]
    if not categories.is_valid(category):
        raise RuleLoadError(f"Unknown category: {category}")

    # Validate against directory name
    expected_dir = path.parent.name
    if category != expected_dir:
        raise RuleLoadError(f"Category '{category}' doesn't match directory '{expected_dir}'")

    # Validate entity type
    applies_to = data["applies_to"]
    if not entity_types.is_valid(applies_to):
        raise RuleLoadError(f"Unknown entity type: {applies_to}")

    # Validate severity
    try:
        severity = Severity(data["severity"])
    except ValueError:
        raise RuleLoadError(f"Invalid severity: {data['severity']}")

    # Parse detection block
    detection = _parse_detection(data["detection"])

    # Parse finding template
    ft_data = data["finding_template"]
    finding_template = FindingTemplate(
        title=ft_data.get("title", data["title"]),
        description_override=ft_data.get("description_override", ""),
        evidence_fields=tuple(ft_data.get("evidence_fields", [])),
    )

    # Parse remediation
    rem_data = data["remediation"]
    remediation = RuleRemediation(
        summary=rem_data.get("summary", ""),
        steps=tuple(rem_data.get("steps", [])),
        references=tuple(
            RuleReference(title=r["title"], url=r["url"])
            for r in rem_data.get("references", [])
        ),
        estimated_effort=rem_data.get("estimated_effort", ""),
    )

    # Parse compliance mappings (validated against registry)
    compliance_mappings = []
    for cm in data.get("compliance", []):
        ok, err = compliance_registry.validate_rule_mapping(
            cm["framework"], cm["control_id"]
        )
        if not ok:
            logger.warning("Rule %s: invalid compliance mapping — %s", rule_id, err)
            continue
        compliance_mappings.append(RuleComplianceMapping(
            framework=cm["framework"],
            control_id=cm["control_id"],
            relevance=Relevance(cm.get("relevance", "primary")),
        ))

    return Rule(
        id=rule_id,
        version=data["version"],
        enabled=data.get("enabled", True),
        title=data["title"],
        description=data["description"],
        severity=severity,
        category=category,
        applies_to=applies_to,
        required_tables=tuple(data["required_tables"]),
        detection=detection,
        finding_template=finding_template,
        remediation=remediation,
        subcategory=data.get("subcategory", ""),
        severity_score=data.get("severity_score"),
        params=data.get("params", {}),
        compliance=tuple(compliance_mappings),
        references=tuple(
            RuleReference(title=r["title"], url=r["url"])
            for r in data.get("references", [])
        ),
        tags=tuple(data.get("tags", [])),
        data_sources=tuple(data.get("data_sources", data.get("required_tables", []))),
        minimum_sap_release=data.get("minimum_sap_release", ""),
        confidence=float(data.get("confidence", 0.8)),
        false_positive_guidance=data.get("false_positive_guidance", ""),
        owner=data.get("owner", "security-engineering"),
        deprecated=bool(data.get("deprecated", False)),
        deprecation_note=data.get("deprecation_note", ""),
    )


def _parse_detection(det_data: dict) -> DeclarativeDetection | PluginDetection:
    """Parse the detection block from rule YAML."""
    det_type = det_data.get("type")

    if det_type == "declarative":
        source = det_data.get("source")
        expression = det_data.get("expression", "").strip()
        if not source:
            raise RuleLoadError("Declarative detection missing 'source'")
        if not expression:
            raise RuleLoadError("Declarative detection missing 'expression'")

        ok, err = validate_expression(expression)
        if not ok:
            raise RuleLoadError(f"Invalid expression: {err}")

        return DeclarativeDetection(source=source, expression=expression)

    elif det_type == "plugin":
        module = det_data.get("module")
        class_name = det_data.get("class")
        if not module or not class_name:
            raise RuleLoadError("Plugin detection missing 'module' or 'class'")
        return PluginDetection(
            module=module,
            class_name=class_name,
            config=det_data.get("config", {}),
        )

    else:
        raise RuleLoadError(f"Unknown detection type: {det_type}")
