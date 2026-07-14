"""Runtime discovery for rules, registries, and compliance catalogs."""

from __future__ import annotations

import os
import sysconfig
from pathlib import Path

_REQUIRED_RESOURCE_DIRS = ("registries", "rules", "compliance")


def _is_resource_root(path: Path) -> bool:
    return all((path / name).is_dir() for name in _REQUIRED_RESOURCE_DIRS)


def get_resource_root() -> Path:
    """Locate the analyzer's non-Python rule and framework resources.

    Supports source checkouts, editable installs, regular wheel installs, and an
    explicit ``SAP_SECURITY_ANALYZER_HOME`` deployment override.
    """
    candidates: list[Path] = []
    configured = os.environ.get("SAP_SECURITY_ANALYZER_HOME")
    if configured:
        candidates.append(Path(configured).expanduser())

    package_parent = Path(__file__).resolve().parent.parent
    candidates.extend([
        package_parent,
        Path.cwd(),
        Path(sysconfig.get_path("data")) / "share" / "sap-security-analyzer",
    ])

    seen: set[Path] = set()
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if _is_resource_root(resolved):
            return resolved

    searched = ", ".join(str(path) for path in seen)
    raise FileNotFoundError(
        "Could not locate SAP analyzer resources (registries/, rules/, compliance/). "
        f"Searched: {searched}"
    )
