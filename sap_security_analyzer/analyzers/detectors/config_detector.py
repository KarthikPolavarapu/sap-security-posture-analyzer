"""System configuration detectors — parameter compliance checks."""

from __future__ import annotations

from typing import Any, Iterator

from sap_security_analyzer.model.entities import Parameter
from sap_security_analyzer.parsers.data_store import DataStore


class ParameterComplianceDetector:
    """Check a specific system parameter against an expected value/operator."""

    def __init__(
        self, data_store: DataStore, params: dict, config: dict | None = None
    ) -> None:
        self.data_store = data_store
        self.param_name = params.get("parameter_name", "")
        self.operator = params.get("operator", "==")
        self.expected = params.get("expected_value", "")

    def detect(self) -> Iterator[tuple[Parameter, dict[str, Any]]]:
        parameters = self.data_store.parameters()

        if not parameters:
            # No system parameters loaded at all — skip rather than
            # reporting every parameter as "NOT SET"
            return

        param = parameters.get(self.param_name)

        if param is None:
            # Parameters file was provided but this specific one is missing
            missing_param = Parameter(
                name=self.param_name,
                current_value="NOT SET",
            )
            yield missing_param, {
                "parameter_name": self.param_name,
                "current_value": "NOT SET",
                "expected_value": self.expected,
                "default_value": "",
                "reason": "Parameter not found in system configuration",
            }
            return

        if not self._check_compliance(param.current_value, self.operator, self.expected):
            yield param, {
                "parameter_name": param.name,
                "current_value": param.current_value,
                "expected_value": self.expected,
                "default_value": param.default_value,
                "reason": f"Value {param.current_value} does not satisfy {self.operator} {self.expected}",
            }

    def _check_compliance(self, current: str, operator: str, expected: str) -> bool:
        """Compare current value against expected using the given operator."""
        try:
            curr_num = float(current)
            exp_num = float(expected)
        except (ValueError, TypeError):
            # String comparison
            if operator == "==":
                return current == expected
            elif operator == "!=":
                return current != expected
            return False

        if operator == ">=":
            return curr_num >= exp_num
        elif operator == "<=":
            return curr_num <= exp_num
        elif operator == ">":
            return curr_num > exp_num
        elif operator == "<":
            return curr_num < exp_num
        elif operator == "==":
            return curr_num == exp_num
        elif operator == "!=":
            return curr_num != exp_num
        return False
