"""Closed enumerations for the SAP Security Posture Analyzer."""

from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    """Finding severity — closed enum per FINDINGS_SCHEMA.md."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def sort_order(self) -> int:
        return _SEVERITY_ORDER[self]

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.sort_order < other.sort_order

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.sort_order <= other.sort_order

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.sort_order > other.sort_order

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.sort_order >= other.sort_order


_SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class LifecycleState(str, Enum):
    """Finding lifecycle state — mutable."""
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    UNDER_REVIEW = "under_review"
    IN_PROGRESS = "in_progress"
    REMEDIATION_PLANNED = "remediation_planned"
    MITIGATED = "mitigated"
    RESOLVED = "resolved"
    REOPENED = "reopened"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"


class ScanStatus(str, Enum):
    """Scan execution status."""
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    PARTIAL = "partial"


class AnalyzerOutcome(str, Enum):
    """Per-analyzer outcome within a scan."""
    RAN = "ran"
    SKIPPED = "skipped"
    FAILED = "failed"


class Relevance(str, Enum):
    """Compliance control relevance."""
    PRIMARY = "primary"
    SUPPORTING = "supporting"


class AccountType(str, Enum):
    """SAP user account types (USTYP)."""
    DIALOG = "A"
    SYSTEM = "B"
    COMMUNICATION = "C"
    SERVICE = "S"
    REFERENCE = "L"

    @property
    def display_name(self) -> str:
        return _ACCOUNT_TYPE_NAMES[self]


_ACCOUNT_TYPE_NAMES = {
    AccountType.DIALOG: "Dialog",
    AccountType.SYSTEM: "System",
    AccountType.COMMUNICATION: "Communication",
    AccountType.SERVICE: "Service",
    AccountType.REFERENCE: "Reference",
}


class RoleType(str, Enum):
    """SAP role types — computed during parsing, not stored in SAP."""
    SINGLE = "single"
    COMPOSITE = "composite"
    DERIVED = "derived"
