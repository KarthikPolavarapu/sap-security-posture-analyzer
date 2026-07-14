"""Portable connector for demonstrations without an SAP system."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sap_security_analyzer.connectors.base import ConnectorResult, build_manifest
from sap_security_analyzer.parsers.data_store import DataStore
from sap_security_analyzer.paths import get_resource_root


@dataclass
class MockSAPConnector:
    data_dir: Path | None = None
    source_system: str = "SYNTHETIC-S4"
    client: str = "100"
    connector_id: str = "mock_sap"

    def collect(self) -> ConnectorResult:
        data_dir = self.data_dir or (get_resource_root() / "data" / "test_data")
        if not data_dir.exists():
            # Source checkouts keep demo data next to the package resource root.
            candidate = Path(__file__).resolve().parents[2] / "data" / "test_data"
            data_dir = candidate
        store = DataStore.load_from_directory(
            data_dir,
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
                metadata={"synthetic": True},
            ),
        )
