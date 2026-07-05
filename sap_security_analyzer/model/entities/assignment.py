"""User-Role assignment entity."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class UserRoleAssignment:
    """A single user-to-role assignment from AGR_USERS."""
    user_id: str
    role_name: str
    valid_from: datetime | None
    valid_to: datetime | None

    def is_valid_at(self, ts: datetime) -> bool:
        """Check if this assignment is valid at a given timestamp.

        Uses snapshot_ts, not wall clock — per DATA_CONTRACT.md.
        """
        if self.valid_from and ts < self.valid_from:
            return False
        if self.valid_to and ts > self.valid_to:
            return False
        return True
