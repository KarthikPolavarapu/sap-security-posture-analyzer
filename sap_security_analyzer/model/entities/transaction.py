"""Transaction code entity."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Transaction:
    """Transaction code from TSTC + TSTCT."""
    tcode: str
    description: str = ""
