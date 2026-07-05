"""Registry loader for categories and entity types.

Per FINDINGS_SCHEMA.md §4.9: these are open strings validated against
YAML registry files, not closed enums.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CategoryDef:
    """A registered finding category."""
    id: str
    display_name: str
    description: str = ""
    sort_order: int = 0


@dataclass(frozen=True)
class EntityTypeDef:
    """A registered entity type."""
    id: str
    model_class: str | None = None
    data_store_accessor: str | None = None


class CategoryRegistry:
    """In-memory registry of valid finding categories."""

    def __init__(self) -> None:
        self._categories: dict[str, CategoryDef] = {}

    @classmethod
    def load(cls, path: Path) -> CategoryRegistry:
        reg = cls()
        if not path.exists():
            logger.warning("Categories registry not found: %s", path)
            return reg

        with open(path) as f:
            entries = yaml.safe_load(f) or []

        for entry in entries:
            cat = CategoryDef(
                id=entry["id"],
                display_name=entry.get("display_name", entry["id"]),
                description=entry.get("description", ""),
                sort_order=entry.get("sort_order", 0),
            )
            reg._categories[cat.id] = cat

        logger.info("Loaded %d categories: %s", len(reg._categories), list(reg._categories.keys()))
        return reg

    def is_valid(self, category_id: str) -> bool:
        return category_id in self._categories

    def get(self, category_id: str) -> CategoryDef | None:
        return self._categories.get(category_id)

    def all_ids(self) -> list[str]:
        return sorted(self._categories.keys(), key=lambda c: self._categories[c].sort_order)

    def all_categories(self) -> list[CategoryDef]:
        return sorted(self._categories.values(), key=lambda c: c.sort_order)


class EntityTypeRegistry:
    """In-memory registry of valid entity types."""

    def __init__(self) -> None:
        self._types: dict[str, EntityTypeDef] = {}

    @classmethod
    def load(cls, path: Path) -> EntityTypeRegistry:
        reg = cls()
        if not path.exists():
            logger.warning("Entity types registry not found: %s", path)
            return reg

        with open(path) as f:
            entries = yaml.safe_load(f) or []

        for entry in entries:
            et = EntityTypeDef(
                id=entry["id"],
                model_class=entry.get("model_class"),
                data_store_accessor=entry.get("data_store_accessor"),
            )
            reg._types[et.id] = et

        logger.info("Loaded %d entity types: %s", len(reg._types), list(reg._types.keys()))
        return reg

    def is_valid(self, entity_type: str) -> bool:
        return entity_type in self._types

    def get(self, entity_type: str) -> EntityTypeDef | None:
        return self._types.get(entity_type)

    def all_ids(self) -> list[str]:
        return sorted(self._types.keys())
