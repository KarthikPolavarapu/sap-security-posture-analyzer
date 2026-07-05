"""Segregation of Duties Analyzer — cross-role conflict detection."""

from sap_security_analyzer.analyzers.base import BaseAnalyzer


class SoDAnalyzer(BaseAnalyzer):
    id = "sod"
    version = "1.0.0"
    category = "sod"

    @property
    def required_tables(self) -> list[str]:
        return ["AGR_USERS", "AGR_TCODES"]
