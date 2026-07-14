# v2.1 Implementation Summary

## Delivered

### Collection and integration

- Read-only connector contract and manifests.
- File, scheduled-directory, mock, and bounded OData connectors.
- Source-system/client context and source-artifact inventories.
- CSV/TSV upload support and content-based table detection.

### Graph and correlation

- Directed authorization graph for users, roles, composite/derived relationships, transactions, and authorization values.
- Evidence-bearing edges and bounded entitlement path explanation.
- Graph context attached to correlated attack paths.

### Behavioral security

- Canonical Security Audit Log event entity and normalizer.
- Four stateful authentication, privileged-use, account-state, and privilege-escalation detections.
- Sixth analyzer domain and synthetic telemetry fixtures.

### Evidence and governance

- Finding-level source lineage.
- Dataset, artifact, and rule-pack SHA-256 fingerprints.
- Canonical scan evidence manifest with optional HMAC-SHA256 seal.
- Stable finding identity shared by SARIF, drift, and lifecycle inheritance.
- Owner, due date, ticket, mitigation, risk exception, approval, and verification fields.
- Governance validation, carry-forward, exception expiry, and automatic reopening.

### Rule engineering

- JSON Schema validation.
- Rule ownership, confidence, data source, minimum release, false-positive, and deprecation metadata.
- Lint, coverage, synthetic execution, and version-aware rule-pack diff commands.

### API and operations

- Durable scan/finding APIs.
- Workflow update API.
- API-key option, rate limiting, request IDs, security headers, health, metrics, and bounded uploads.
- Benchmark command and CI enhancements.

### Validation

- 81 automated tests.
- 34/34 rules validated and triggered on the synthetic test landscape.
- Source, report, graph, workflow, API, and connector behavior covered.

## Not falsely claimed

The following recommendations require external systems or authentic organizational context and are therefore documented rather than represented as completed enterprise capabilities:

- Production SAP endpoint validation and least-privilege role certification.
- Risk-weight calibration against historical incidents or fraud outcomes.
- Enterprise OIDC/RBAC and tenant isolation.
- PostgreSQL, distributed workers, and encrypted object storage.
- Universal SAP release compatibility.
- Automated write-back remediation.
- Public-key report signing and non-repudiation.

The repository supplies extension points and deployment guidance for these areas without overstating their maturity.
