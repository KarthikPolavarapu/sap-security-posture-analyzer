"""Finding — the atomic data object every analyzer produces.

Per FINDINGS_SCHEMA.md: one Finding per (rule, entity) pair.
Immutable discovery facts + mutable lifecycle state.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)

from sap_security_analyzer.model.enums import LifecycleState, Relevance, Severity
from sap_security_analyzer.model.lineage import EvidenceLineage


# --- Immutable sub-objects ---

@dataclass(frozen=True)
class Subject:
    """What the finding is about — always a single entity."""
    entity_type: str
    entity_id: str
    entity_name: str = ""
    related_entities: tuple[RelatedEntity, ...] = ()


@dataclass(frozen=True)
class RelatedEntity:
    """Secondary entity relevant to a finding (e.g. conflicting roles in SoD)."""
    entity_type: str
    entity_id: str


@dataclass(frozen=True)
class Evidence:
    """Structured proof — an auditor must be able to verify from this alone."""
    source_tables: tuple[str, ...]
    facts: dict[str, Any]
    snapshot_ts: datetime
    lineage: EvidenceLineage = field(default_factory=EvidenceLineage)


@dataclass(frozen=True)
class RemediationStep:
    """A single remediation reference link."""
    title: str
    url: str


@dataclass(frozen=True)
class Remediation:
    """Default remediation guidance."""
    summary: str
    steps: tuple[str, ...] = ()
    references: tuple[RemediationStep, ...] = ()
    estimated_effort: str = ""  # low, medium, high


@dataclass(frozen=True)
class ComplianceControl:
    """A single compliance framework control mapping."""
    framework: str
    control_id: str
    control_name: str     # denormalized from catalog at emission time
    relevance: Relevance


@dataclass(frozen=True)
class Compliance:
    """Compliance mappings on a finding."""
    controls: tuple[ComplianceControl, ...] = ()




@dataclass(frozen=True)
class RiskAssessment:
    """Operational prioritization derived from severity and finding context."""
    score: float = 0.0
    priority: str = "P4"
    band: str = "informational"
    confidence: float = 0.0
    factors: tuple[str, ...] = ()


@dataclass(frozen=True)
class Provenance:
    """How the finding came into being — for reproducibility."""
    scan_id: str
    analyzer_id: str
    analyzer_version: str
    created_at: datetime
    schema_version: str = "1.0"
    input_fingerprint: str = ""


# --- Mutable lifecycle ---

@dataclass
class LifecycleNote:
    """A single audit trail comment."""
    ts: datetime
    author: str
    text: str


@dataclass
class Lifecycle:
    """Mutable lifecycle state of a finding."""
    state: LifecycleState = LifecycleState.OPEN
    state_updated_at: datetime = field(default_factory=_utcnow)
    state_updated_by: str = ""
    notes: list[LifecycleNote] = field(default_factory=list)
    due_date: datetime | None = None
    owner: str = ""
    ticket_reference: str = ""
    mitigation: str = ""
    exception_justification: str = ""
    exception_expires_at: datetime | None = None
    approved_by: str = ""
    resolution_verified_at: datetime | None = None
    resolution_verified_by: str = ""


# --- The Finding itself ---

@dataclass
class Finding:
    """The atomic unit of the entire system.

    Immutable discovery facts + mutable lifecycle.
    One Finding per (rule, entity) pair. Never grouped in storage.
    """
    # Identity (immutable)
    finding_id: str
    rule_id: str
    rule_version: str

    # Classification (immutable)
    title: str
    description: str
    severity: Severity
    category: str
    subcategory: str = ""
    tags: tuple[str, ...] = ()

    # Subject (immutable, singular)
    subject: Subject = field(default_factory=lambda: Subject(entity_type="", entity_id=""))

    # Evidence (immutable)
    evidence: Evidence = field(
        default_factory=lambda: Evidence(source_tables=(), facts={}, snapshot_ts=_utcnow())
    )

    # Remediation (immutable)
    remediation: Remediation = field(default_factory=lambda: Remediation(summary=""))

    # Compliance (immutable)
    compliance: Compliance = field(default_factory=Compliance)

    # Contextual risk (derived, explainable)
    risk: RiskAssessment = field(default_factory=RiskAssessment)

    # Lifecycle (mutable)
    lifecycle: Lifecycle = field(default_factory=Lifecycle)

    # Provenance (immutable)
    provenance: Provenance = field(
        default_factory=lambda: Provenance(
            scan_id="", analyzer_id="", analyzer_version="",
            created_at=_utcnow(),
        )
    )

    @staticmethod
    def generate_id() -> str:
        """Generate a new UUID v4 finding ID."""
        return str(uuid.uuid4())

    @property
    def severity_score(self) -> float | None:
        """Numeric severity score, if set in evidence.facts."""
        return self.evidence.facts.get("severity_score")

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a dict suitable for JSON storage."""
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "severity_score": self.evidence.facts.get("severity_score"),
            "category": self.category,
            "subcategory": self.subcategory,
            "tags": list(self.tags),
            "subject": {
                "entity_type": self.subject.entity_type,
                "entity_id": self.subject.entity_id,
                "entity_name": self.subject.entity_name,
                "related_entities": [
                    {"entity_type": r.entity_type, "entity_id": r.entity_id}
                    for r in self.subject.related_entities
                ],
            },
            "evidence": {
                "source_tables": list(self.evidence.source_tables),
                "facts": self.evidence.facts,
                "snapshot_ts": self.evidence.snapshot_ts.isoformat(),
                "lineage": self.evidence.lineage.to_dict(),
            },
            "remediation": {
                "summary": self.remediation.summary,
                "steps": list(self.remediation.steps),
                "references": [
                    {"title": r.title, "url": r.url}
                    for r in self.remediation.references
                ],
                "estimated_effort": self.remediation.estimated_effort,
            },
            "compliance": {
                "controls": [
                    {
                        "framework": c.framework,
                        "control_id": c.control_id,
                        "control_name": c.control_name,
                        "relevance": c.relevance.value,
                    }
                    for c in self.compliance.controls
                ],
            },
            "risk": {
                "score": self.risk.score,
                "priority": self.risk.priority,
                "band": self.risk.band,
                "confidence": self.risk.confidence,
                "factors": list(self.risk.factors),
            },
            "lifecycle": {
                "state": self.lifecycle.state.value,
                "state_updated_at": self.lifecycle.state_updated_at.isoformat(),
                "state_updated_by": self.lifecycle.state_updated_by,
                "notes": [
                    {"ts": n.ts.isoformat(), "author": n.author, "text": n.text}
                    for n in self.lifecycle.notes
                ],
                "due_date": self.lifecycle.due_date.isoformat() if self.lifecycle.due_date else None,
                "owner": self.lifecycle.owner,
                "ticket_reference": self.lifecycle.ticket_reference,
                "mitigation": self.lifecycle.mitigation,
                "exception_justification": self.lifecycle.exception_justification,
                "exception_expires_at": self.lifecycle.exception_expires_at.isoformat() if self.lifecycle.exception_expires_at else None,
                "approved_by": self.lifecycle.approved_by,
                "resolution_verified_at": self.lifecycle.resolution_verified_at.isoformat() if self.lifecycle.resolution_verified_at else None,
                "resolution_verified_by": self.lifecycle.resolution_verified_by,
            },
            "provenance": {
                "scan_id": self.provenance.scan_id,
                "analyzer_id": self.provenance.analyzer_id,
                "analyzer_version": self.provenance.analyzer_version,
                "created_at": self.provenance.created_at.isoformat(),
                "input_fingerprint": self.provenance.input_fingerprint,
                "schema_version": self.provenance.schema_version,
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        """Deserialize from a dict (JSON payload)."""
        subject_data = data.get("subject", {})
        evidence_data = data.get("evidence", {})
        remediation_data = data.get("remediation", {})
        compliance_data = data.get("compliance", {})
        risk_data = data.get("risk", {})
        lifecycle_data = data.get("lifecycle", {})
        provenance_data = data.get("provenance", {})

        return cls(
            finding_id=data["finding_id"],
            rule_id=data["rule_id"],
            rule_version=data["rule_version"],
            title=data["title"],
            description=data["description"],
            severity=Severity(data["severity"]),
            category=data["category"],
            subcategory=data.get("subcategory", ""),
            tags=tuple(data.get("tags", [])),
            subject=Subject(
                entity_type=subject_data.get("entity_type", ""),
                entity_id=subject_data.get("entity_id", ""),
                entity_name=subject_data.get("entity_name", ""),
                related_entities=tuple(
                    RelatedEntity(entity_type=r["entity_type"], entity_id=r["entity_id"])
                    for r in subject_data.get("related_entities", [])
                ),
            ),
            evidence=Evidence(
                source_tables=tuple(evidence_data.get("source_tables", [])),
                facts=evidence_data.get("facts", {}),
                snapshot_ts=datetime.fromisoformat(evidence_data["snapshot_ts"])
                if "snapshot_ts" in evidence_data else _utcnow(),
                lineage=EvidenceLineage.from_dict(evidence_data.get("lineage")),
            ),
            remediation=Remediation(
                summary=remediation_data.get("summary", ""),
                steps=tuple(remediation_data.get("steps", [])),
                references=tuple(
                    RemediationStep(title=r["title"], url=r["url"])
                    for r in remediation_data.get("references", [])
                ),
                estimated_effort=remediation_data.get("estimated_effort", ""),
            ),
            compliance=Compliance(
                controls=tuple(
                    ComplianceControl(
                        framework=c["framework"],
                        control_id=c["control_id"],
                        control_name=c.get("control_name", ""),
                        relevance=Relevance(c["relevance"]),
                    )
                    for c in compliance_data.get("controls", [])
                ),
            ),
            risk=RiskAssessment(
                score=float(risk_data.get("score", 0.0)),
                priority=risk_data.get("priority", "P4"),
                band=risk_data.get("band", "informational"),
                confidence=float(risk_data.get("confidence", 0.0)),
                factors=tuple(risk_data.get("factors", [])),
            ),
            lifecycle=Lifecycle(
                state=LifecycleState(lifecycle_data.get("state", "open")),
                state_updated_at=datetime.fromisoformat(lifecycle_data["state_updated_at"])
                if "state_updated_at" in lifecycle_data else _utcnow(),
                state_updated_by=lifecycle_data.get("state_updated_by", ""),
                notes=[
                    LifecycleNote(
                        ts=datetime.fromisoformat(n["ts"]),
                        author=n["author"],
                        text=n["text"],
                    )
                    for n in lifecycle_data.get("notes", [])
                ],
                due_date=datetime.fromisoformat(lifecycle_data["due_date"])
                if lifecycle_data.get("due_date") else None,
                owner=lifecycle_data.get("owner", ""),
                ticket_reference=lifecycle_data.get("ticket_reference", ""),
                mitigation=lifecycle_data.get("mitigation", ""),
                exception_justification=lifecycle_data.get("exception_justification", ""),
                exception_expires_at=datetime.fromisoformat(lifecycle_data["exception_expires_at"])
                if lifecycle_data.get("exception_expires_at") else None,
                approved_by=lifecycle_data.get("approved_by", ""),
                resolution_verified_at=datetime.fromisoformat(lifecycle_data["resolution_verified_at"])
                if lifecycle_data.get("resolution_verified_at") else None,
                resolution_verified_by=lifecycle_data.get("resolution_verified_by", ""),
            ),
            provenance=Provenance(
                scan_id=provenance_data.get("scan_id", ""),
                analyzer_id=provenance_data.get("analyzer_id", ""),
                analyzer_version=provenance_data.get("analyzer_version", ""),
                created_at=datetime.fromisoformat(provenance_data["created_at"])
                if "created_at" in provenance_data else _utcnow(),
                input_fingerprint=provenance_data.get("input_fingerprint", ""),
                schema_version=provenance_data.get("schema_version", "1.0"),
            ),
        )
