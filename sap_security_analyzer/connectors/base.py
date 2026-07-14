"""Read-only connector contracts for SAP security data collection."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

from sap_security_analyzer.parsers.data_store import DataStore


@dataclass(frozen=True)
class ConnectorManifest:
    connector_id: str
    collected_at: datetime
    source_system: str = ""
    client: str = ""
    tables: tuple[str, ...] = ()
    row_counts: dict[str, int] = field(default_factory=dict)
    warnings: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "connector_id": self.connector_id,
            "collected_at": self.collected_at.isoformat(),
            "source_system": self.source_system,
            "client": self.client,
            "tables": list(self.tables),
            "row_counts": self.row_counts,
            "warnings": list(self.warnings),
            "metadata": self.metadata,
        }


@dataclass(frozen=True)
class ConnectorResult:
    data_store: DataStore
    manifest: ConnectorManifest


class ReadOnlyConnector(Protocol):
    connector_id: str

    def collect(self) -> ConnectorResult:
        """Collect bounded read-only data and return a normalized DataStore."""


def build_manifest(
    connector_id: str,
    store: DataStore,
    source_system: str = "",
    client: str = "",
    warnings: tuple[str, ...] = (),
    metadata: dict[str, Any] | None = None,
) -> ConnectorManifest:
    snapshot = store.snapshot_metadata
    return ConnectorManifest(
        connector_id=connector_id,
        collected_at=datetime.now(timezone.utc),
        source_system=source_system,
        client=client,
        tables=tuple(snapshot.tables_present),
        row_counts=dict(snapshot.row_counts),
        warnings=tuple([*snapshot.warnings, *warnings]),
        metadata=metadata or {},
    )
