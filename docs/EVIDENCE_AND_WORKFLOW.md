# Evidence Lineage and Finding Workflow

## Evidence lineage

A finding's evidence includes both security facts and reproducibility context.

```text
EvidenceLineage
├── artifact_ids
├── record_refs
├── dataset_fingerprint
├── rule_pack_fingerprint
├── connector_id
├── source_system
├── client
├── extraction_ts
├── completeness
└── warnings
```

`SourceArtifact` records the source URI, SHA-256, byte size, row count, extraction time, connector, system, client, and non-secret metadata.

## Scan evidence manifest

Each scan summary contains a manifest with:

- Scan ID and schema version.
- Dataset and rule-pack fingerprints.
- Connector manifest.
- Source-artifact inventory.
- Snapshot completeness warnings.
- Canonical content digest.
- Optional HMAC-SHA256 seal and key identifier.

The HMAC option provides tamper evidence when the key is protected independently. It is not a public-key signature or non-repudiation mechanism.

## Stable finding identity

Drift, SARIF, and lifecycle carry-forward use one shared identity function based on:

- Rule ID.
- Subject entity type and ID.
- Normalized security-relevant evidence facts.

Scan-local timestamps and scoring fields are excluded. This prevents workflow metadata from being attached to a different finding that happens to share a rule and subject.

## Lifecycle governance

Workflow updates are stored in the finding payload and an append-only workflow event table. State changes also retain the legacy lifecycle event stream.

Governance invariants:

- `accepted_risk` requires justification, approval, and a future expiry.
- `mitigated` and `resolved` require mitigation evidence.
- `resolved` requires explicit verification.
- `false_positive` requires an analyst note.
- Reappearing mitigated/resolved findings become `reopened`.
- Expired accepted-risk findings are reopened when still present.

Lifecycle carry-forward is performed after findings are persisted and before final scan summaries are generated.

## Audit limitations

SQLite provides a useful local audit history but is not an immutable ledger. Production deployments should add database access controls, encrypted backups, centralized logs, retention policy, and independent evidence storage.
