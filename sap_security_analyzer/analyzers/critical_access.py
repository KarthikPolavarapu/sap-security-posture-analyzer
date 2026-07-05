"""Critical Access Analyzer — sensitive transactions and authorization objects."""

from sap_security_analyzer.analyzers.base import BaseAnalyzer


class CriticalAccessAnalyzer(BaseAnalyzer):
    id = "critical_access"
    version = "1.0.0"
    category = "critical_access"

    @property
    def required_tables(self) -> list[str]:
        return ["AGR_USERS", "AGR_TCODES", "AGR_1251"]
