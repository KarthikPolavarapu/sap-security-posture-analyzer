"""Behavioral detections over SAP security telemetry."""

from sap_security_analyzer.analyzers.base import BaseAnalyzer


class BehavioralSecurityAnalyzer(BaseAnalyzer):
    id = "behavioral_security"
    version = "1.0.0"
    category = "behavioral_security"
