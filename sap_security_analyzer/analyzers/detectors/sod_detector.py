"""SoD conflict detector plugin.

Builds user → effective-transactions graph once, then checks
each rule's side_a / side_b transaction sets for overlapping users.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Iterator

from sap_security_analyzer.model.entities import User
from sap_security_analyzer.parsers.data_store import DataStore


@dataclass(frozen=True)
class _SyntheticUser:
    """Lightweight stand-in when USR02 is not loaded but AGR_USERS is."""
    user_id: str
    client: str = ""
    account_type: str = ""
    user_group: str = ""
    lock_status: str = ""
    lock_status_raw: int = 0
    last_login: object = None
    created_at: object = None
    created_by: str = ""
    valid_from: object = None
    valid_to: object = None
    password_hash_class: str = ""


class SoDTransactionConflictDetector:
    """Detect users who have transactions from both sides of an SoD conflict.

    Uses the rule's params.side_a.tcodes and params.side_b.tcodes
    to identify users with conflicting transaction access.
    Works with or without USR02 — only AGR_USERS + AGR_TCODES are required.
    """

    def __init__(
        self, data_store: DataStore, params: dict, config: dict | None = None
    ) -> None:
        self.data_store = data_store
        self.params = params
        self.side_a_tcodes = set(params.get("side_a", {}).get("tcodes", []))
        self.side_b_tcodes = set(params.get("side_b", {}).get("tcodes", []))
        self.side_a_name = params.get("side_a", {}).get("name", "Side A")
        self.side_b_name = params.get("side_b", {}).get("name", "Side B")

    def detect(self) -> Iterator[tuple[User | _SyntheticUser, dict[str, Any]]]:
        """Yield (user, evidence_facts) for each user with the SoD conflict."""
        # Build role → tcodes mapping
        role_tcodes: dict[str, set[str]] = defaultdict(set)
        for assignment in self.data_store.user_role_assignments():
            for tcode in self.data_store.role_transactions(assignment.role_name):
                role_tcodes[assignment.role_name].add(tcode)

        # Build user → roles mapping
        user_roles: dict[str, set[str]] = defaultdict(set)
        for assignment in self.data_store.user_role_assignments():
            user_roles[assignment.user_id].add(assignment.role_name)

        # Build user → tcodes (via roles)
        user_tcodes: dict[str, set[str]] = {}
        for user_id, roles in user_roles.items():
            tcodes: set[str] = set()
            for role in roles:
                tcodes.update(role_tcodes.get(role, set()))
            user_tcodes[user_id] = tcodes

        # Check each user for the conflict
        for user_id, tcodes in user_tcodes.items():
            a_match = tcodes & self.side_a_tcodes
            b_match = tcodes & self.side_b_tcodes

            if a_match and b_match:
                # Use real User if USR02 is loaded, otherwise synthesize one
                user = self.data_store.user(user_id)
                if user is None:
                    user = _SyntheticUser(user_id=user_id)

                # Find which roles provide each side
                roles_a = sorted(
                    r for r in user_roles[user_id]
                    if role_tcodes.get(r, set()) & self.side_a_tcodes
                )
                roles_b = sorted(
                    r for r in user_roles[user_id]
                    if role_tcodes.get(r, set()) & self.side_b_tcodes
                )

                conflict_type = (
                    "same_role" if set(roles_a) & set(roles_b) else "cross_role"
                )

                yield user, {
                    "side_a_tcodes": sorted(a_match),
                    "side_b_tcodes": sorted(b_match),
                    "side_a_roles": roles_a,
                    "side_b_roles": roles_b,
                    "conflict_type": conflict_type,
                    "side_a_name": self.side_a_name,
                    "side_b_name": self.side_b_name,
                }
