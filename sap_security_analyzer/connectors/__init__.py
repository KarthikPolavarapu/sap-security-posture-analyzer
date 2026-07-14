"""Read-only connector implementations."""

from sap_security_analyzer.connectors.base import ConnectorManifest, ConnectorResult, ReadOnlyConnector
from sap_security_analyzer.connectors.file_export import FileExportConnector
from sap_security_analyzer.connectors.mock import MockSAPConnector
from sap_security_analyzer.connectors.odata import ODataConnector
from sap_security_analyzer.connectors.scheduled_directory import ScheduledDirectoryConnector

__all__ = [
    "ConnectorManifest",
    "ConnectorResult",
    "ReadOnlyConnector",
    "FileExportConnector",
    "MockSAPConnector",
    "ODataConnector",
    "ScheduledDirectoryConnector",
]
