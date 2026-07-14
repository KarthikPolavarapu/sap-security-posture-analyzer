"""Evidence-lineage models used to reproduce and audit scan results."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class SourceArtifact:
    """A bounded, fingerprinted source object consumed by a connector."""

    artifact_id: str
    table_name: str
    source_uri: str
    sha256: str
    size_bytes: int
    row_count: int
    extracted_at: datetime
    connector_id: str = "file_export"
    source_system: str = ""
    client: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "table_name": self.table_name,
            "source_uri": self.source_uri,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "row_count": self.row_count,
            "extracted_at": self.extracted_at.isoformat(),
            "connector_id": self.connector_id,
            "source_system": self.source_system,
            "client": self.client,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SourceArtifact":
        return cls(
            artifact_id=data["artifact_id"],
            table_name=data.get("table_name", ""),
            source_uri=data.get("source_uri", ""),
            sha256=data.get("sha256", ""),
            size_bytes=int(data.get("size_bytes", 0)),
            row_count=int(data.get("row_count", 0)),
            extracted_at=datetime.fromisoformat(data["extracted_at"]),
            connector_id=data.get("connector_id", "file_export"),
            source_system=data.get("source_system", ""),
            client=data.get("client", ""),
            metadata=data.get("metadata", {}),
        )


@dataclass(frozen=True)
class EvidenceLineage:
    """Reproducibility context attached to a finding's evidence."""

    artifact_ids: tuple[str, ...] = ()
    record_refs: tuple[str, ...] = ()
    dataset_fingerprint: str = ""
    rule_pack_fingerprint: str = ""
    connector_id: str = ""
    source_system: str = ""
    client: str = ""
    extraction_ts: datetime | None = None
    completeness: str = "complete"
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_ids": list(self.artifact_ids),
            "record_refs": list(self.record_refs),
            "dataset_fingerprint": self.dataset_fingerprint,
            "rule_pack_fingerprint": self.rule_pack_fingerprint,
            "connector_id": self.connector_id,
            "source_system": self.source_system,
            "client": self.client,
            "extraction_ts": self.extraction_ts.isoformat() if self.extraction_ts else None,
            "completeness": self.completeness,
            "warnings": list(self.warnings),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "EvidenceLineage":
        data = data or {}
        extraction_ts = data.get("extraction_ts")
        return cls(
            artifact_ids=tuple(data.get("artifact_ids", [])),
            record_refs=tuple(data.get("record_refs", [])),
            dataset_fingerprint=data.get("dataset_fingerprint", ""),
            rule_pack_fingerprint=data.get("rule_pack_fingerprint", ""),
            connector_id=data.get("connector_id", ""),
            source_system=data.get("source_system", ""),
            client=data.get("client", ""),
            extraction_ts=datetime.fromisoformat(extraction_ts) if extraction_ts else None,
            completeness=data.get("completeness", "complete"),
            warnings=tuple(data.get("warnings", [])),
        )
