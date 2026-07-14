"""Normalizers — convert raw DataFrames into canonical domain objects.

Each function takes a pandas DataFrame (from the parser) and yields
typed domain objects. Analyzers never see raw DataFrames.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

import pandas as pd

from sap_security_analyzer.model.entities import (
    Authorization,
    Parameter,
    Role,
    SecurityEvent,
    Transaction,
    User,
    UserRoleAssignment,
)
from sap_security_analyzer.model.enums import AccountType, RoleType

logger = logging.getLogger(__name__)


# --- Lock status decoding ---

_LOCK_DESCRIPTIONS = {
    0: "UNLOCKED",
    32: "LOCKED_BY_ADMIN",
    64: "LOCKED_BY_FAILED_LOGINS",
    128: "LOCKED_BY_ADMIN_AND_FAILED_LOGINS",
}


def _decode_lock_status(uflag_str: str) -> tuple[str, int]:
    """Decode UFLAG into human-readable lock status + raw int."""
    try:
        raw = int(uflag_str) if uflag_str else 0
    except ValueError:
        raw = 0
    return _LOCK_DESCRIPTIONS.get(raw, f"LOCKED({raw})"), raw


def _parse_sap_date(date_str: str) -> datetime | None:
    """Parse SAP DD.MM.YYYY date. Returns None for 00.00.0000 and empty strings."""
    if not date_str or date_str in ("00.00.0000", "0000-00-00", ""):
        return None
    for fmt in ("%d.%m.%Y", "%Y-%m-%d", "%Y%m%d"):
        try:
            return datetime.strptime(date_str, fmt)
        except ValueError:
            continue
    return None


def _resolve_account_type(ustyp: str) -> AccountType:
    """Map USTYP to AccountType, defaulting to DIALOG."""
    try:
        return AccountType(ustyp)
    except ValueError:
        return AccountType.DIALOG


# --- Normalizers ---

def normalize_users(df: pd.DataFrame) -> list[User]:
    """Normalize USR02 DataFrame into User domain objects."""
    users = []
    for _, row in df.iterrows():
        lock_desc, lock_raw = _decode_lock_status(row.get("UFLAG", "0"))
        users.append(User(
            user_id=row.get("BNAME", ""),
            client=row.get("MANDT", ""),
            account_type=_resolve_account_type(row.get("USTYP", "A")),
            user_group=row.get("CLASS", ""),
            lock_status=lock_desc,
            lock_status_raw=lock_raw,
            last_login=_parse_sap_date(row.get("TRDAT", "")),
            created_at=_parse_sap_date(row.get("ERDAT", "")),
            created_by=row.get("ANAME", ""),
            valid_from=_parse_sap_date(row.get("GLTGV", "")),
            valid_to=_parse_sap_date(row.get("GLTGB", "")),
            password_hash_class=row.get("CODVN", ""),
        ))
    logger.info("Normalized %d users from USR02", len(users))
    return users


def normalize_user_role_assignments(df: pd.DataFrame) -> list[UserRoleAssignment]:
    """Normalize AGR_USERS DataFrame into UserRoleAssignment objects."""
    assignments = []
    for _, row in df.iterrows():
        assignments.append(UserRoleAssignment(
            user_id=row.get("UNAME", ""),
            role_name=row.get("AGR_NAME", ""),
            valid_from=_parse_sap_date(row.get("FROM_DAT", "")),
            valid_to=_parse_sap_date(row.get("TO_DAT", "")),
        ))
    logger.info("Normalized %d user-role assignments from AGR_USERS", len(assignments))
    return assignments


def normalize_authorizations(df: pd.DataFrame) -> list[Authorization]:
    """Normalize AGR_1251 DataFrame into Authorization objects."""
    auths = []
    for _, row in df.iterrows():
        deleted = row.get("DELETED", "")
        modified = row.get("MODIFIED", "")
        auths.append(Authorization(
            role_name=row.get("AGR_NAME", ""),
            object=row.get("OBJECT", ""),
            auth_name=row.get("AUTH", ""),
            field=row.get("FIELD", ""),
            value=row.get("LOW", ""),
            value_to=row.get("HIGH", ""),
            modified=modified.upper() in ("X", "1", "TRUE"),
            deleted=deleted.upper() in ("X", "1", "TRUE"),
        ))
    logger.info("Normalized %d authorizations from AGR_1251", len(auths))
    return auths


def normalize_roles(
    agr_define_df: pd.DataFrame | None,
    agr_agrs_df: pd.DataFrame | None,
    agr_users_df: pd.DataFrame | None = None,
) -> list[Role]:
    """Normalize AGR_DEFINE + AGR_AGRS into Role objects.

    If AGR_DEFINE is not available, synthesize roles from AGR_USERS role names.
    role_type is computed:
    - derived if PARENT_AGR is non-empty
    - composite if the role appears in AGR_AGRS as a parent
    - single otherwise
    """
    # Build composite parent → children mapping
    composite_children: dict[str, list[str]] = {}
    if agr_agrs_df is not None:
        for _, row in agr_agrs_df.iterrows():
            parent = row.get("AGR_NAME", "")
            child = row.get("CHILD_AGR", "")
            if parent and child:
                composite_children.setdefault(parent, []).append(child)

    roles = []
    if agr_define_df is not None and len(agr_define_df) > 0:
        for _, row in agr_define_df.iterrows():
            role_name = row.get("AGR_NAME", "")
            parent_agr = row.get("PARENT_AGR", "")

            if parent_agr:
                role_type = RoleType.DERIVED
            elif role_name in composite_children:
                role_type = RoleType.COMPOSITE
            else:
                role_type = RoleType.SINGLE

            roles.append(Role(
                role_name=role_name,
                role_type=role_type,
                parent_role=parent_agr if parent_agr else None,
                child_roles=tuple(composite_children.get(role_name, [])),
                description=row.get("TEXT", ""),
            ))
    elif agr_users_df is not None:
        # Synthesize from AGR_USERS — we know roles exist but have no AGR_DEFINE
        role_names = agr_users_df["AGR_NAME"].unique()
        for name in role_names:
            role_type = RoleType.COMPOSITE if name in composite_children else RoleType.SINGLE
            roles.append(Role(
                role_name=name,
                role_type=role_type,
                child_roles=tuple(composite_children.get(name, [])),
            ))

    logger.info("Normalized %d roles", len(roles))
    return roles


def normalize_parameters_json(data: dict) -> list[Parameter]:
    """Normalize system parameters from JSON format.

    Handles multiple JSON layouts:
    - Flat: {"param_name": {"current_value": "x", ...}, ...}
    - Wrapped: {"parameters": {"param_name": {...}, ...}}
    - Value/baseline keys (legacy): {"param_name": {"value": "x", "baseline": "y"}}
    - Simple: {"param_name": "value"}

    Keys starting with '_' (e.g. '_comment') are skipped.
    """
    # Unwrap {"parameters": {...}} envelope if present
    if "parameters" in data and isinstance(data["parameters"], dict):
        data = data["parameters"]

    params = []
    for name, val in data.items():
        if name.startswith("_"):
            continue
        if isinstance(val, dict):
            # Support both current_value/default_value and value/baseline keys
            current = str(val.get("current_value", val.get("value", "")))
            default = str(val.get("default_value", val.get("baseline", "")))
            profile = str(val.get("profile_source", ""))
            params.append(Parameter(
                name=name,
                current_value=current,
                default_value=default,
                profile_source=profile,
            ))
        else:
            params.append(Parameter(
                name=name,
                current_value=str(val),
            ))
    return params


def normalize_parameters_csv(df: pd.DataFrame) -> list[Parameter]:
    """Normalize system parameters from CSV DataFrame."""
    params = []
    for _, row in df.iterrows():
        params.append(Parameter(
            name=row.get("name", ""),
            current_value=str(row.get("current_value", "")),
            default_value=str(row.get("default_value", "")),
            profile_source=str(row.get("profile_source", "")),
        ))
    return params


def normalize_parameters_df(df: pd.DataFrame) -> list[Parameter]:
    """Normalize system parameters from a content-classified DataFrame.

    Expects columns already mapped to canonical names by column_mapper:
    name, current_value, default_value (optional), profile_source (optional).
    """
    params = []
    for _, row in df.iterrows():
        name = str(row.get("name", "")).strip()
        if not name:
            continue
        params.append(Parameter(
            name=name,
            current_value=str(row.get("current_value", "")),
            default_value=str(row.get("default_value", "")),
            profile_source=str(row.get("profile_source", "")),
        ))
    logger.info("Normalized %d parameters from DataFrame", len(params))
    return params


def _parse_event_timestamp(value: object) -> datetime | None:
    """Parse common ISO/SAP audit timestamp representations."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    candidates = (
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y%m%d%H%M%S",
        "%d.%m.%Y %H:%M:%S",
    )
    normalized = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        pass
    for fmt in candidates:
        try:
            parsed = datetime.strptime(text, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            continue
    return None


def normalize_security_events(df: pd.DataFrame) -> list[SecurityEvent]:
    """Normalize a generic SAP Security Audit Log export.

    The loader accepts canonical columns plus common aliases so the demo can
    ingest Security Audit Log, authorization-trace, and SIEM-normalized CSVs.
    """
    from hashlib import sha256

    aliases = {
        "timestamp": ("TIMESTAMP", "EVENT_TIME", "DATETIME", "TIME", "UTC_TIMESTAMP"),
        "user_id": ("USER_ID", "BNAME", "UNAME", "USER", "USERNAME"),
        "event_type": ("EVENT_TYPE", "EVENT", "ACTION", "MESSAGE_ID", "TYPE"),
        "outcome": ("OUTCOME", "RESULT", "STATUS", "SUCCESS"),
        "client": ("CLIENT", "MANDT"),
        "source_ip": ("SOURCE_IP", "IP_ADDRESS", "TERMINAL", "HOST"),
        "transaction": ("TRANSACTION", "TCODE", "TCD"),
        "object_type": ("OBJECT_TYPE", "OBJECT", "AUTH_OBJECT"),
        "object_name": ("OBJECT_NAME", "OBJECT_ID", "RESOURCE"),
        "message": ("MESSAGE", "DETAIL", "TEXT", "DESCRIPTION"),
        "event_id": ("EVENT_ID", "ID", "UUID"),
    }

    upper_map = {str(column).upper(): column for column in df.columns}

    def value(row: pd.Series, field: str, default: str = "") -> str:
        for alias in aliases[field]:
            original = upper_map.get(alias)
            if original is not None:
                raw = row.get(original, default)
                if pd.isna(raw):
                    return default
                return str(raw).strip()
        return default

    events: list[SecurityEvent] = []
    for index, row in df.iterrows():
        timestamp = _parse_event_timestamp(value(row, "timestamp"))
        if timestamp is None:
            logger.warning("Skipping security event row %s with invalid timestamp", index)
            continue
        user_id = value(row, "user_id")
        event_type = value(row, "event_type").upper()
        outcome = value(row, "outcome").upper()
        transaction = value(row, "transaction").upper()
        raw_id = value(row, "event_id")
        if not raw_id:
            material = f"{timestamp.isoformat()}|{user_id}|{event_type}|{outcome}|{transaction}|{index}"
            raw_id = sha256(material.encode("utf-8")).hexdigest()[:24]
        events.append(SecurityEvent(
            event_id=raw_id,
            timestamp=timestamp,
            user_id=user_id,
            event_type=event_type,
            outcome=outcome,
            client=value(row, "client"),
            source_ip=value(row, "source_ip"),
            transaction=transaction,
            object_type=value(row, "object_type").upper(),
            object_name=value(row, "object_name"),
            message=value(row, "message"),
        ))
    logger.info("Normalized %d security events", len(events))
    return events
