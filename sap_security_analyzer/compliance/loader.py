"""Compliance framework registry and catalog loader.

Per COMPLIANCE_MAPPINGS.md: loads registry.yaml and all enabled catalogs,
builds in-memory lookup for (framework_id, control_id) → control object.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class FrameworkEntry:
    """A single entry in the compliance registry."""
    id: str
    name: str
    version: str
    catalog_file: str
    enabled: bool


@dataclass(frozen=True)
class Control:
    """A single control from a framework catalog."""
    id: str
    group: str
    category: str
    name: str
    applicability: str  # "applicable" or "not_applicable_to_sap"
    description: str = ""


@dataclass
class FrameworkCatalog:
    """A loaded framework catalog with all its controls."""
    id: str
    name: str
    version: str
    controls: dict[str, Control] = field(default_factory=dict)
    groups: list[dict[str, str]] = field(default_factory=list)

    @property
    def applicable_controls(self) -> list[Control]:
        return [c for c in self.controls.values() if c.applicability != "not_applicable_to_sap"]

    @property
    def total_controls(self) -> int:
        return len(self.controls)

    @property
    def applicable_count(self) -> int:
        return len(self.applicable_controls)


class ComplianceRegistry:
    """In-memory registry of all recognized compliance frameworks and their controls.

    Built at startup, used for:
    1. Validating rule compliance mappings
    2. Denormalizing control_name onto findings at emission time
    3. Coverage and gap reporting
    """

    def __init__(self) -> None:
        self._frameworks: dict[str, FrameworkEntry] = {}
        self._catalogs: dict[str, FrameworkCatalog] = {}
        self._control_lookup: dict[tuple[str, str], Control] = {}

    @classmethod
    def load(cls, compliance_dir: Path) -> ComplianceRegistry:
        """Load registry and all enabled catalogs from the compliance directory."""
        registry = cls()

        registry_path = compliance_dir / "registry.yaml"
        if not registry_path.exists():
            logger.warning("No compliance registry found at %s", registry_path)
            return registry

        with open(registry_path) as f:
            entries = yaml.safe_load(f) or []

        for entry_data in entries:
            entry = FrameworkEntry(
                id=entry_data["id"],
                name=entry_data["name"],
                version=entry_data["version"],
                catalog_file=entry_data["catalog_file"],
                enabled=entry_data.get("enabled", True),
            )
            registry._frameworks[entry.id] = entry

            if not entry.enabled:
                logger.info("Framework %s is disabled, skipping catalog load", entry.id)
                continue

            catalog_path = compliance_dir / entry.catalog_file
            if not catalog_path.exists():
                logger.error("Catalog file %s not found for framework %s", catalog_path, entry.id)
                continue

            catalog = registry._load_catalog(catalog_path, entry)
            if catalog:
                registry._catalogs[entry.id] = catalog
                for control in catalog.controls.values():
                    registry._control_lookup[(entry.id, control.id)] = control

        registry._log_coverage_summary()
        return registry

    def _load_catalog(self, path: Path, entry: FrameworkEntry) -> FrameworkCatalog | None:
        """Load a single framework catalog YAML file."""
        try:
            with open(path) as f:
                data = yaml.safe_load(f)
        except Exception as e:
            logger.error("Failed to parse catalog %s: %s", path, e)
            return None

        fw_data = data.get("framework", {})
        catalog = FrameworkCatalog(
            id=fw_data.get("id", entry.id),
            name=fw_data.get("name", entry.name),
            version=fw_data.get("version", entry.version),
            groups=data.get("groups", []),
        )

        for ctrl_data in data.get("controls", []):
            control = Control(
                id=ctrl_data["id"],
                group=ctrl_data.get("group", ""),
                category=ctrl_data.get("category", ""),
                name=ctrl_data["name"],
                applicability=ctrl_data.get("applicability", "applicable"),
                description=ctrl_data.get("description", ""),
            )
            catalog.controls[control.id] = control

        logger.info(
            "Loaded framework %s: %d controls (%d applicable)",
            catalog.id, catalog.total_controls, catalog.applicable_count,
        )
        return catalog

    def _log_coverage_summary(self) -> None:
        """Log a summary of loaded frameworks."""
        for fid, catalog in self._catalogs.items():
            logger.info(
                "Framework %s v%s: %d total / %d applicable controls",
                fid, catalog.version, catalog.total_controls, catalog.applicable_count,
            )

    # --- Public API ---

    def is_framework_known(self, framework_id: str) -> bool:
        return framework_id in self._frameworks

    def is_framework_enabled(self, framework_id: str) -> bool:
        entry = self._frameworks.get(framework_id)
        return entry.enabled if entry else False

    def get_control(self, framework_id: str, control_id: str) -> Control | None:
        return self._control_lookup.get((framework_id, control_id))

    def get_control_name(self, framework_id: str, control_id: str) -> str:
        """Denormalize control_name for embedding in a Finding."""
        control = self.get_control(framework_id, control_id)
        return control.name if control else ""

    def get_catalog(self, framework_id: str) -> FrameworkCatalog | None:
        return self._catalogs.get(framework_id)

    def all_enabled_frameworks(self) -> list[str]:
        return [fid for fid, entry in self._frameworks.items() if entry.enabled]

    def validate_rule_mapping(
        self, framework_id: str, control_id: str
    ) -> tuple[bool, str]:
        """Validate a single rule compliance mapping. Returns (ok, error_msg)."""
        if not self.is_framework_known(framework_id):
            return False, f"Unknown framework: {framework_id}"

        if not self.is_framework_enabled(framework_id):
            return True, ""  # Silent drop for disabled frameworks

        control = self.get_control(framework_id, control_id)
        if control is None:
            return False, f"Unknown control {control_id} in framework {framework_id}"

        return True, ""
