"""Canonical security telemetry event."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class SecurityEvent:
    """Normalized SAP security event from SAL, trace, or audit extracts."""

    event_id: str
    timestamp: datetime
    user_id: str
    event_type: str
    outcome: str
    client: str = ""
    source_ip: str = ""
    transaction: str = ""
    object_type: str = ""
    object_name: str = ""
    message: str = ""
    raw_source: str = "SAL_EVENTS"

    @property
    def is_failure(self) -> bool:
        return self.outcome.upper() in {"FAIL", "FAILED", "DENIED", "ERROR"}

    @property
    def is_success(self) -> bool:
        return self.outcome.upper() in {"SUCCESS", "SUCCEEDED", "OK", "ALLOW", "ALLOWED"}
