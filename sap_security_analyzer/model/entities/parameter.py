"""System parameter entity."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Parameter:
    """A single system parameter from RSPARAM/RZ11 export."""
    name: str
    current_value: str
    default_value: str = ""
    profile_source: str = ""  # instance / default / user-defined
