"""Role domain entity — canonical representation of an SAP role."""

from __future__ import annotations

from dataclasses import dataclass, field

from sap_security_analyzer.model.enums import RoleType


@dataclass(frozen=True)
class Role:
    """Normalized role entity from AGR_DEFINE + AGR_AGRS.

    role_type is computed during parsing:
    - derived if PARENT_AGR is non-empty
    - composite if the role appears in AGR_AGRS as a parent
    - single otherwise
    """
    role_name: str
    role_type: RoleType
    parent_role: str | None = None       # for derived roles
    child_roles: tuple[str, ...] = ()    # for composites (tuple for immutability)
    description: str = ""
