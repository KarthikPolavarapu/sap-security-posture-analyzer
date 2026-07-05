"""System Configuration Analyzer — parameter compliance checks."""

from sap_security_analyzer.analyzers.base import BaseAnalyzer


class SystemConfigAnalyzer(BaseAnalyzer):
    id = "system_config"
    version = "1.0.0"
    category = "system_config"

    @property
    def required_tables(self) -> list[str]:
        # System params are loaded separately, not from SE16 tables
        return []
