"""User Security Analyzer — account lifecycle, authentication, and privilege risks."""

from sap_security_analyzer.analyzers.base import BaseAnalyzer


class UserSecurityAnalyzer(BaseAnalyzer):
    id = "user_security"
    version = "1.0.0"
    category = "user_security"

    @property
    def required_tables(self) -> list[str]:
        return ["USR02"]
