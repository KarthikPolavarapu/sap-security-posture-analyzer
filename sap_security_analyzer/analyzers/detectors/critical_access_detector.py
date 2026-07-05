"""Critical access detectors — transactions and authorization objects."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterator

from sap_security_analyzer.model.entities import Authorization, Role, User
from sap_security_analyzer.parsers.data_store import DataStore


class CriticalTransactionDetector:
    """Detect users with access to critical transaction codes."""

    def __init__(
        self, data_store: DataStore, params: dict, config: dict | None = None
    ) -> None:
        self.data_store = data_store
        self.critical_tcodes: dict[str, str] = params.get("critical_tcodes", {})

    def detect(self) -> Iterator[tuple[User, dict[str, Any]]]:
        """Yield (user, facts) for each user-critical-tcode pair."""
        # Build role → tcodes
        role_tcodes: dict[str, set[str]] = defaultdict(set)
        for assignment in self.data_store.user_role_assignments():
            for tcode in self.data_store.role_transactions(assignment.role_name):
                role_tcodes[assignment.role_name].add(tcode)

        # For each user, check their effective transactions
        user_roles: dict[str, set[str]] = defaultdict(set)
        for assignment in self.data_store.user_role_assignments():
            user_roles[assignment.user_id].add(assignment.role_name)

        seen: set[tuple[str, str]] = set()  # (user_id, tcode) dedup

        for user_id, roles in user_roles.items():
            user = self.data_store.user(user_id)
            if user is None:
                continue

            for role_name in roles:
                for tcode in role_tcodes.get(role_name, set()):
                    if tcode in self.critical_tcodes:
                        key = (user_id, tcode)
                        if key in seen:
                            continue
                        seen.add(key)

                        yield user, {
                            "tcode": tcode,
                            "tcode_description": self.critical_tcodes[tcode],
                            "role_name": role_name,
                        }


class CriticalAuthObjectDetector:
    """Detect roles containing critical authorization object values."""

    def __init__(
        self, data_store: DataStore, params: dict, config: dict | None = None
    ) -> None:
        self.data_store = data_store
        self.critical_auths = params.get("critical_auth_objects", [])

    def detect(self) -> Iterator[tuple[Any, dict[str, Any]]]:
        """Yield (role_proxy, facts) for each role with a critical auth object.

        Since the subject is 'role', we create a simple namespace object
        with the role_name attribute.
        """
        # Build a set of all role names that have authorizations
        role_names: set[str] = set()
        for auth in self.data_store.all_authorizations():
            role_names.add(auth.role_name)

        seen: set[tuple[str, str, str]] = set()  # (role, object, field) dedup

        for role_name in sorted(role_names):
            for auth in self.data_store.role_authorizations(role_name):
                for crit in self.critical_auths:
                    if auth.object != crit["object"]:
                        continue
                    if auth.field != crit["field"]:
                        continue
                    if auth.value not in crit["values"]:
                        continue

                    key = (role_name, auth.object, auth.field)
                    if key in seen:
                        continue
                    seen.add(key)

                    # Create a role-like proxy for the finding subject
                    role = self.data_store.role(role_name)
                    if role is None:
                        # Synthesize a minimal role proxy
                        from sap_security_analyzer.model.entities import Role
                        from sap_security_analyzer.model.enums import RoleType
                        role = Role(role_name=role_name, role_type=RoleType.SINGLE)

                    yield role, {
                        "auth_object": auth.object,
                        "auth_field": auth.field,
                        "auth_value": auth.value,
                        "auth_description": crit.get("description", ""),
                    }
