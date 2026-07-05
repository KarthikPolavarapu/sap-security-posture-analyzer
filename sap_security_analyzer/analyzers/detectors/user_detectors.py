"""Plugin detectors for user security rules.

Each detector class follows the plugin contract:
- __init__(data_store, params, config)
- detect() -> Iterator[(entity, evidence_facts)]
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

from sap_security_analyzer.model.entities import User
from sap_security_analyzer.model.enums import AccountType
from sap_security_analyzer.parsers.data_store import DataStore


class DormantAccountDetector:
    """Detect active accounts that haven't logged in for N days."""

    def __init__(
        self, data_store: DataStore, params: dict, config: dict | None = None
    ) -> None:
        self.data_store = data_store
        self.params = params
        self.config = config or {}
        self.dormancy_days = self.config.get(
            "dormancy_days", params.get("dormancy_days", 90)
        )

    def detect(self) -> Iterator[tuple[User, dict[str, Any]]]:
        now = datetime.now(timezone.utc)
        threshold = now - timedelta(days=self.dormancy_days)

        for user in self.data_store.users():
            if user.is_locked:
                continue
            if user.last_login is None:
                continue  # Never logged in — handled by USR-004
            # Make last_login timezone-aware for comparison
            last_login = user.last_login
            if last_login.tzinfo is None:
                last_login = last_login.replace(tzinfo=timezone.utc)
            if last_login < threshold:
                days_idle = (now - last_login).days
                yield user, {"days_idle": days_idle}


class ServiceAccountDialogDetector:
    """Detect accounts with service-like names that have Dialog (A) login type."""

    DEFAULT_PATTERNS = ["svc", "service", "batch", "rfc", "interface", "sys", "bg_"]

    def __init__(
        self, data_store: DataStore, params: dict, config: dict | None = None
    ) -> None:
        self.data_store = data_store
        self.params = params
        self.config = config or {}
        self.patterns = params.get("service_name_patterns", self.DEFAULT_PATTERNS)

    def detect(self) -> Iterator[tuple[User, dict[str, Any]]]:
        for user in self.data_store.users():
            if user.is_locked:
                continue
            if user.account_type != AccountType.DIALOG:
                continue

            lower_name = user.user_id.lower()
            if any(pattern in lower_name for pattern in self.patterns):
                yield user, {"matched_pattern": next(
                    p for p in self.patterns if p in lower_name
                )}
