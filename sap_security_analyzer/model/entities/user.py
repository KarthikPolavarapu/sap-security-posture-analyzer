"""User domain entity — canonical representation of an SAP user account."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sap_security_analyzer.model.enums import AccountType


@dataclass(frozen=True)
class User:
    """Normalized user entity from USR02.

    Immutable after construction. Analyzers read attributes;
    they never modify users.
    """
    user_id: str
    client: str
    account_type: AccountType
    user_group: str
    lock_status: str          # "UNLOCKED" or description of lock state
    lock_status_raw: int      # UFLAG value: 0=unlocked, 32=admin, 64=failed logins, etc.
    last_login: datetime | None
    created_at: datetime | None
    created_by: str
    valid_from: datetime | None
    valid_to: datetime | None
    password_hash_class: str  # CODVN value
    password_last_changed: datetime | None = None  # from USH02 if available

    @property
    def is_locked(self) -> bool:
        return self.lock_status_raw != 0

    @property
    def is_unlocked(self) -> bool:
        return self.lock_status_raw == 0

    @property
    def account_type_display(self) -> str:
        try:
            return AccountType(self.account_type).display_name
        except ValueError:
            return str(self.account_type)
