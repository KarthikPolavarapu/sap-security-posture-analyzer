"""Authorization value entity from AGR_1251."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Authorization:
    """A single authorization value within a role (from AGR_1251)."""
    role_name: str
    object: str          # auth object e.g. S_TCODE, S_DEVELOP
    auth_name: str       # AUTH field
    field: str           # e.g. TCD, ACTVT
    value: str           # LOW value
    value_to: str = ""   # HIGH value (range end)
    modified: bool = False
    deleted: bool = False

    @property
    def is_wildcard(self) -> bool:
        return self.value == "*"

    @property
    def is_range(self) -> bool:
        return bool(self.value_to)
