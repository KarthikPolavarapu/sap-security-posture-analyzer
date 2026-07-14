"""Canonical domain entities for the SAP Security Posture Analyzer."""

from sap_security_analyzer.model.entities.assignment import UserRoleAssignment
from sap_security_analyzer.model.entities.authorization import Authorization
from sap_security_analyzer.model.entities.parameter import Parameter
from sap_security_analyzer.model.entities.role import Role
from sap_security_analyzer.model.entities.security_event import SecurityEvent
from sap_security_analyzer.model.entities.transaction import Transaction
from sap_security_analyzer.model.entities.user import User

__all__ = [
    "Authorization",
    "Parameter",
    "Role",
    "SecurityEvent",
    "Transaction",
    "User",
    "UserRoleAssignment",
]
