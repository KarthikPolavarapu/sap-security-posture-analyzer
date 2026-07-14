"""BaseAnalyzer — the contract every analyzer implements.

Per ANALYZER_INTERFACE.md: five things — id, version, category,
required_tables, and a run() that yields atomic findings.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Iterator

from sap_security_analyzer.engine.expression import evaluate_expression
from sap_security_analyzer.model.enums import LifecycleState, Relevance, Severity
from sap_security_analyzer.model.finding import (
    Compliance,
    ComplianceControl,
    Evidence,
    Finding,
    Lifecycle,
    Provenance,
    Remediation,
    RemediationStep,
    Subject,
)
from sap_security_analyzer.model.rule import (
    DeclarativeDetection,
    PluginDetection,
    Rule,
)
from sap_security_analyzer.model.scan import ScanContext, ValidationResult
from sap_security_analyzer.parsers.data_store import DataStore

logger = logging.getLogger(__name__)


class BaseAnalyzer:
    """Base class for all security analyzers.

    Subclasses set id, version, category as class-level attributes.
    Minimal subclasses inherit run() for declarative-only rules.
    Custom-orchestration analyzers override run().
    """

    id: str = ""
    version: str = "0.0.0"
    category: str = ""

    def __init__(self, rules: list[Rule], config: dict | None = None) -> None:
        self.rules = rules
        self.config = config or {}

    @property
    def required_tables(self) -> list[str]:
        """Canonical table names from the data contract.

        Override in subclass to declare explicit dependencies.
        Default: union of all assigned rules' required_tables.
        """
        tables: set[str] = set()
        for rule in self.rules:
            tables.update(rule.required_tables)
        return sorted(tables)

    def validate_inputs(self, data_store: DataStore) -> ValidationResult:
        """Confirm the DataStore has what this analyzer needs.

        Called by the engine before run(). Returns errors (block) or warnings (allow).
        """
        errors = []
        warnings = []

        for table in self.required_tables:
            if not data_store.has_table(table):
                errors.append(f"Required table {table} is missing")

        if errors:
            return ValidationResult(is_valid=False, errors=errors, warnings=warnings)

        return ValidationResult(is_valid=True, errors=[], warnings=warnings)

    def run(
        self,
        data_store: DataStore,
        scan_context: ScanContext,
    ) -> Iterator[Finding]:
        """Yield atomic findings — one per (rule, entity) pair.

        Default implementation handles declarative rules.
        Override for custom orchestration (SoD, cross-table analysis).
        """
        for rule in self.rules:
            if not rule.enabled:
                continue

            if isinstance(rule.detection, DeclarativeDetection):
                yield from self._run_declarative(rule, data_store, scan_context)
            elif isinstance(rule.detection, PluginDetection):
                yield from self._run_plugin(rule, data_store, scan_context)

    def _run_declarative(
        self,
        rule: Rule,
        data_store: DataStore,
        scan_context: ScanContext,
    ) -> Iterator[Finding]:
        """Evaluate a declarative rule against each entity from the source accessor."""
        detection = rule.detection
        assert isinstance(detection, DeclarativeDetection)

        # Resolve source accessor
        accessor = getattr(data_store, detection.source, None)
        if accessor is None:
            logger.warning(
                "Rule %s: source accessor '%s' not found on DataStore",
                rule.id, detection.source,
            )
            return

        entities = accessor() if callable(accessor) else accessor
        for entity in entities:
            try:
                if evaluate_expression(detection.expression, entity, rule.params):
                    yield self._build_finding(rule, entity, {}, scan_context, data_store)
            except Exception as e:
                logger.error("Rule %s: expression error on entity: %s", rule.id, e)

    def _run_plugin(
        self,
        rule: Rule,
        data_store: DataStore,
        scan_context: ScanContext,
    ) -> Iterator[Finding]:
        """Load and run a plugin detector for a rule."""
        detection = rule.detection
        assert isinstance(detection, PluginDetection)

        try:
            import importlib
            module = importlib.import_module(detection.module)
            detector_cls = getattr(module, detection.class_name)
            detector = detector_cls(
                data_store=data_store,
                params=rule.params,
                config=detection.config,
            )
        except (ImportError, AttributeError) as e:
            logger.error("Rule %s: failed to load plugin %s.%s: %s",
                         rule.id, detection.module, detection.class_name, e)
            return

        try:
            for entity, evidence_facts in detector.detect():
                yield self._build_finding(rule, entity, evidence_facts, scan_context, data_store)
        except Exception as e:
            logger.error("Rule %s: plugin error: %s", rule.id, e)

    def _build_finding(
        self,
        rule: Rule,
        entity: Any,
        extra_facts: dict[str, Any],
        scan_context: ScanContext,
        data_store: DataStore,
    ) -> Finding:
        """Build an atomic Finding from a matched rule + entity."""
        now = datetime.now(timezone.utc)

        # Extract entity attributes for evidence.facts and template rendering
        entity_attrs = self._extract_entity_attrs(entity, rule.finding_template.evidence_fields)
        entity_attrs.update(extra_facts)

        # Render templated strings
        title = self._render_template(rule.finding_template.title, entity_attrs)
        description = rule.description
        if rule.finding_template.description_override:
            description = self._render_template(
                rule.finding_template.description_override, entity_attrs
            )

        remediation_summary = self._render_template(rule.remediation.summary, entity_attrs)
        remediation_steps = tuple(
            self._render_template(s, entity_attrs) for s in rule.remediation.steps
        )

        # Resolve entity identity
        entity_type = rule.applies_to
        entity_id = self._get_entity_id(entity, entity_type)
        entity_name = self._get_entity_name(entity)

        # Build compliance controls with denormalized control_name
        controls = []
        for cm in rule.compliance:
            from sap_security_analyzer.compliance.loader import ComplianceRegistry
            # control_name will be denormalized by the engine
            controls.append(ComplianceControl(
                framework=cm.framework,
                control_id=cm.control_id,
                control_name="",  # engine fills this
                relevance=cm.relevance,
            ))

        if rule.severity_score is not None:
            entity_attrs["severity_score"] = rule.severity_score

        return Finding(
            finding_id=Finding.generate_id(),
            rule_id=rule.id,
            rule_version=rule.version,
            title=title,
            description=description,
            severity=rule.severity,
            category=rule.category,
            subcategory=rule.subcategory,
            tags=rule.tags,
            subject=Subject(
                entity_type=entity_type,
                entity_id=entity_id,
                entity_name=entity_name,
            ),
            evidence=Evidence(
                source_tables=rule.required_tables,
                facts=entity_attrs,
                snapshot_ts=scan_context.snapshot_ts,
                lineage=data_store.lineage_for_tables(
                    rule.required_tables,
                    dataset_fingerprint=scan_context.input_fingerprint,
                    rule_pack_fingerprint=scan_context.rule_pack_fingerprint,
                    record_refs=(
                        f"{rule.applies_to}:{entity_id}",
                        *tuple(
                            f"{table}:{rule.applies_to}={entity_id}"
                            for table in rule.required_tables
                        ),
                    ),
                ),
            ),
            remediation=Remediation(
                summary=remediation_summary,
                steps=remediation_steps,
                references=tuple(
                    RemediationStep(title=r.title, url=r.url)
                    for r in rule.remediation.references
                ),
                estimated_effort=rule.remediation.estimated_effort,
            ),
            compliance=Compliance(controls=tuple(controls)),
            lifecycle=Lifecycle(state=LifecycleState.OPEN, state_updated_at=now),
            provenance=Provenance(
                scan_id=scan_context.scan_id,
                analyzer_id=self.id,
                analyzer_version=self.version,
                created_at=now,
                input_fingerprint=scan_context.input_fingerprint,
                schema_version="2.0",
            ),
        )

    def _extract_entity_attrs(self, entity: Any, fields: tuple[str, ...]) -> dict[str, Any]:
        """Extract named attributes from an entity for evidence.facts."""
        attrs: dict[str, Any] = {}
        for field_name in fields:
            val = getattr(entity, field_name, None)
            if val is not None:
                # Serialize datetimes
                if isinstance(val, datetime):
                    val = val.isoformat()
                elif hasattr(val, "value"):  # enums
                    val = val.value
                attrs[field_name] = val
            else:
                attrs[field_name] = None
        return attrs

    def _get_entity_id(self, entity: Any, entity_type: str) -> str:
        """Extract the natural key from an entity."""
        for attr in ("user_id", "role_name", "tcode", "name", "id"):
            val = getattr(entity, attr, None)
            if val:
                return str(val)
        return str(entity)

    def _get_entity_name(self, entity: Any) -> str:
        """Extract a human-friendly name from an entity."""
        for attr in ("description", "entity_name", "display_name"):
            val = getattr(entity, attr, None)
            if val:
                return str(val)
        return ""

    def _render_template(self, template: str, attrs: dict[str, Any]) -> str:
        """Render {placeholder} strings from entity attributes."""
        result = template
        for key, val in attrs.items():
            placeholder = "{" + key + "}"
            if placeholder in result:
                result = result.replace(placeholder, str(val) if val is not None else "")
        return result
