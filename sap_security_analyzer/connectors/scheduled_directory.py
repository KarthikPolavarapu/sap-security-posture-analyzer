"""Connector that selects the newest completed export drop."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sap_security_analyzer.connectors.base import ConnectorResult, build_manifest
from sap_security_analyzer.parsers.data_store import DataStore


@dataclass
class ScheduledDirectoryConnector:
    root_dir: Path
    pattern: str = "*"
    completion_marker: str = ".complete"
    source_system: str = ""
    client: str = ""
    connector_id: str = "scheduled_directory"

    def _select_export(self) -> Path:
        candidates = []
        for path in self.root_dir.glob(self.pattern):
            if not path.is_dir():
                continue
            if self.completion_marker and not (path / self.completion_marker).exists():
                continue
            candidates.append(path)
        if not candidates:
            raise FileNotFoundError(
                f"No completed export directory found under {self.root_dir} matching {self.pattern!r}"
            )
        return max(candidates, key=lambda item: item.stat().st_mtime_ns)

    def collect(self) -> ConnectorResult:
        selected = self._select_export()
        store = DataStore.load_from_directory(
            selected,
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
                metadata={"selected_export": str(selected.resolve())},
            ),
        )
