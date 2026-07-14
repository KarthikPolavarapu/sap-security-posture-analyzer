"""Role design detectors — over-provisioning and sharing analysis."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Iterator

from sap_security_analyzer.model.entities import Role
from sap_security_analyzer.model.enums import RoleType
from sap_security_analyzer.parsers.data_store import DataStore


class ExcessiveTransactionsDetector:
    """Detect roles with more than N transaction codes."""

    def __init__(
        self, data_store: DataStore, params: dict, config: dict | None = None
    ) -> None:
        self.data_store = data_store
        self.max_tcodes = params.get("max_tcodes", 100)

    def detect(self) -> Iterator[tuple[Role, dict[str, Any]]]:
        # Count tcodes per role
        role_tcode_counts: Counter = Counter()
        role_sample_tcodes: dict[str, list[str]] = defaultdict(list)

        for assignment in self.data_store.user_role_assignments():
            role_name = assignment.role_name
            if role_name not in role_tcode_counts:
                tcodes = sorted(self.data_store.role_transactions(role_name))
                role_tcode_counts[role_name] = len(tcodes)
                role_sample_tcodes[role_name] = tcodes[:10]

        for role_name, count in sorted(role_tcode_counts.items()):
            if count > self.max_tcodes:
                role = self.data_store.role(role_name)
                if role is None:
                    role = Role(role_name=role_name, role_type=RoleType.SINGLE)

                yield role, {
                    "tcode_count": count,
                    "threshold": self.max_tcodes,
                    "sample_tcodes": role_sample_tcodes.get(role_name, []),
                }


class OverSharedRoleDetector:
    """Detect roles assigned to more than N users."""

    def __init__(
        self, data_store: DataStore, params: dict, config: dict | None = None
    ) -> None:
        self.data_store = data_store
        self.max_users = params.get("max_users", 50)

    def detect(self) -> Iterator[tuple[Role, dict[str, Any]]]:
        # Count users per role
        role_user_count: Counter = Counter()
        for assignment in self.data_store.user_role_assignments():
            role_user_count[assignment.role_name] += 1

        for role_name, count in sorted(role_user_count.items()):
            if count > self.max_users:
                role = self.data_store.role(role_name)
                if role is None:
                    role = Role(role_name=role_name, role_type=RoleType.SINGLE)

                yield role, {
                    "user_count": count,
                    "threshold": self.max_users,
                }
