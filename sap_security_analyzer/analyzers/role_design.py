"""Role Design Analyzer — over-provisioning, sharing, and design hygiene."""

from sap_security_analyzer.analyzers.base import BaseAnalyzer


class RoleDesignAnalyzer(BaseAnalyzer):
    id = "role_design"
    version = "1.0.0"
    category = "role_design"

    @property
    def required_tables(self) -> list[str]:
        return ["AGR_USERS", "AGR_TCODES"]
