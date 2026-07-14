"""Filesystem-backed SAP export connector."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sap_security_analyzer.connectors.base import ConnectorResult, build_manifest
from sap_security_analyzer.parsers.data_store import DataStore


@dataclass
class FileExportConnector:
    data_dir: Path
    source_system: str = ""
    client: str = ""
    force_table: str | None = None
    connector_id: str = "file_export"

    def collect(self) -> ConnectorResult:
        store = DataStore.load_from_directory(
            self.data_dir,
            force_table=self.force_table,
            connector_id=self.connector_id,
            source_system=self.source_system,
            client=self.client,
        )
        return ConnectorResult(
            data_store=store,
            manifest=build_manifest(
                self.connector_id,
                store,
                source_system=self.source_system,
                client=self.client,
                metadata={"directory": str(self.data_dir.resolve())},
            ),
        )
