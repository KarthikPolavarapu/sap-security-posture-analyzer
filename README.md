# SAP Security Posture Analyzer

A risk-based SAP identity, authorization, configuration, and security-telemetry assessment platform built for defensible cybersecurity engineering demonstrations.

The analyzer converts read-only SAP exports or bounded OData collections into typed security evidence, evaluates a versioned rule pack, builds an authorization graph, correlates attack paths, tracks remediation state across scans, and emits JSON, HTML/PDF, and SARIF 2.1.0 reports.

> The bundled landscape is synthetic. The project is not a compliance certification product and has not been validated against a production SAP estate.

## Project at a glance

| Capability | Current implementation |
|---|---|
| Detection content | 34 versioned rules across 6 security domains |
| Analysis domains | User security, SoD, critical access, role design, system configuration, behavioral security |
| Data collection | File exports, scheduled export drops, mock SAP data, bounded read-only OData |
| Risk analysis | Explainable 0–100 scores, P0–P4 priority, posture score, attack-path correlation |
| Authorization analysis | Evidence-bearing User → Role → Transaction/Authorization graph |
| Telemetry analytics | Failed-login success chains, after-hours privilege use, dormant/locked activity, privilege-change-to-use |
| Governance | Finding ownership, due dates, tickets, mitigation, risk acceptance, resolution verification, automatic reopening |
| Evidence | Full dataset hashes, source-artifact hashes, rule-pack hash, record references, optional HMAC manifest seal |
| Outputs | JSON, standalone HTML/PDF, SARIF 2.1.0, drift reports, graph export, benchmark output |
| Quality | 81 automated tests plus schema linting and 34/34 synthetic rule execution |

On the bundled synthetic landscape, the current release produces:

- 272 atomic findings.
- 30 correlated attack paths.
- 34 critical, 214 high, 23 medium, and 1 low finding.
- A 10.7/100 critical defensive-posture score.
- An authorization graph containing 262 nodes and 363 evidence-bearing edges.

These values describe the included test data only.

## Architecture

```text
Read-only collectors
├── FileExportConnector
├── ScheduledDirectoryConnector
├── MockSAPConnector
└── ODataConnector
          │
          ▼
Secure ingestion and normalization
├── archive and upload limits
├── content classification
├── typed canonical entities
└── source-artifact lineage
          │
          ▼
Security analysis
├── 34 YAML/plugin rules
├── 6 analyzers
├── contextual risk scoring
├── authorization graph
├── attack-path correlation
└── compliance coverage/effectiveness
          │
          ▼
Operations and evidence
├── SQLite scan history
├── finding workflow and audit events
├── drift and regression gates
├── canonical/HMAC evidence manifest
└── JSON, HTML/PDF, SARIF, API, dashboard
```

The `DataStore` is the trust boundary between heterogeneous input and detection logic. Analyzers never read spreadsheets or API responses directly.

## Security engineering highlights

### Secure input boundary

- Rejects ZIP traversal, absolute paths, symbolic links, excessive members, oversized expansion, and suspicious compression ratios.
- Enforces per-file, file-count, and combined web-upload limits.
- Rejects duplicate table uploads and unsupported table overrides.
- Uses safe YAML loading and a closed expression grammar instead of Python `eval`.
- Computes a full order-insensitive SHA-256 dataset fingerprint from every normalized row.

### Evidence lineage

Every finding can identify:

- Source system and SAP client.
- Connector and collection timestamp.
- Source table and artifact SHA-256.
- Dataset and rule-pack fingerprints.
- Record references and completeness warnings.
- Finding, analyzer, rule, and schema versions.

The scan evidence manifest always includes a canonical SHA-256 digest. Set `SAP_SECURITY_ANALYZER_MANIFEST_SIGNING_KEY` to add an HMAC-SHA256 integrity seal.

### Explainable prioritization

Severity is not treated as sufficient context. Each finding receives a risk score, priority, confidence, and factor list. Scan summaries include posture, high-risk identities and roles, rule breadth, attack paths, authorization-graph dimensions, and lifecycle carry-forward results.

### Governed finding lifecycle

Supported states include open, acknowledged, under review, in progress, remediation planned, mitigated, resolved, reopened, accepted risk, and false positive.

Governance checks require:

- Mitigation evidence before a finding can be marked mitigated or resolved.
- Resolution verification before a finding can be resolved.
- Justification, approver, and a future expiry for accepted risk.
- An analyst note for false-positive classification.
- Automatic reopening when a mitigated or resolved condition reappears.

## Installation

Python 3.10 or later is required.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

Validate the repository:

```bash
pytest -q
sap-analyzer validate-rules
sap-analyzer rules lint
sap-analyzer rules test --require-all-triggered
```

## Quick start

Run the portable synthetic demonstration:

```bash
sap-analyzer scan \
  --connector mock \
  --label "Synthetic SAP landscape" \
  --db /tmp/sap-security-scans.db \
  --format json \
  --output reports/scan.json
```

Generate other report formats:

```bash
sap-analyzer scan --connector mock --format html --output reports/scan.html
sap-analyzer scan --connector mock --format sarif --output reports/scan.sarif
```

Use a severity gate in CI:

```bash
sap-analyzer scan --connector file --data exports/ --fail-on high
```

Exit code `3` indicates a policy-gate failure. Input or configuration errors return `2`.

## Connectors

### File exports

```bash
sap-analyzer scan \
  --connector file \
  --data /secure/export/drop \
  --source-system PRD \
  --client 100
```

### Scheduled export drops

The connector chooses the newest directory matching a pattern that contains a completion marker.

```bash
sap-analyzer scan \
  --connector scheduled \
  --data /secure/sap-drops \
  --schedule-pattern 'PRD-*' \
  --completion-marker .complete
```

### Read-only OData

Credentials are read from environment variables and are excluded from connector representations and reports.

```json
{
  "base_url": "https://sap.example.test/sap/opu/odata/security/",
  "endpoints": {
    "USR02": "Users?$format=json",
    "AGR_USERS": "RoleAssignments?$format=json"
  },
  "username_env": "SAP_ODATA_USERNAME",
  "password_env": "SAP_ODATA_PASSWORD",
  "verify_tls": true,
  "timeout_seconds": 20,
  "max_pages": 25,
  "max_rows_per_table": 250000
}
```

```bash
sap-analyzer scan \
  --connector odata \
  --connector-config odata.json \
  --source-system DEV \
  --client 100
```

The connector uses GET only, requires HTTPS by default, bounds pages/rows/response size, and rejects pagination links that leave the configured origin.

See [Connector Framework](docs/CONNECTORS.md).

## Authorization graph

Export the graph or explain effective access for one user:

```bash
sap-analyzer graph --connector mock --output reports/graph.json
sap-analyzer graph --connector mock --user ADMIN_KPOL --limit 50
```

Edges carry source table and record-level evidence references. Graph paths are also attached to correlated attack paths where available.

See [Authorization Graph](docs/AUTHORIZATION_GRAPH.md).

## Rule-pack engineering

```bash
sap-analyzer rules lint
sap-analyzer rules coverage --output reports/rule-coverage.json
sap-analyzer rules test --require-all-triggered
sap-analyzer rules diff \
  --baseline-dir rules-baseline \
  --candidate-dir rules \
  --fail-on-unversioned
```

Rules are validated against `rules/schema.json` and include data-source declarations, confidence, ownership, false-positive guidance, minimum SAP release, compliance mappings, and semantic versions.

## Drift and remediation verification

```bash
sap-analyzer diff \
  --baseline reports/baseline.json \
  --current reports/current.json \
  --format markdown \
  --output reports/drift.md \
  --fail-on-new
```

Stable identities include rule, subject, and normalized evidence—not scan-specific UUIDs. The same identity model is shared by SARIF, drift analysis, and lifecycle carry-forward.

## Evidence-manifest verification

Create a signed report:

```bash
export SAP_SECURITY_ANALYZER_MANIFEST_SIGNING_KEY='replace-with-secret-from-vault'
export SAP_SECURITY_ANALYZER_MANIFEST_SIGNING_KEY_ID='ci-prod-2026-01'
sap-analyzer scan --connector mock --output reports/signed.json
```

Verify it:

```bash
sap-analyzer verify-manifest --report reports/signed.json
```

The HMAC key must come from a secret manager in real deployments. Unsigned manifests still contain a canonical content digest.

## Finding workflow

```bash
sap-analyzer workflow \
  --db /secure/state/scans.db \
  --finding-id FINDING_UUID \
  --actor analyst@example.test \
  --state remediation_planned \
  --owner sap-security \
  --ticket SEC-1427 \
  --mitigation "Remove direct SU01 assignment and regenerate the role" \
  --due-date 2026-08-15T17:00:00+00:00
```

See [Evidence and Workflow](docs/EVIDENCE_AND_WORKFLOW.md).

## FastAPI service

```bash
export SAP_SECURITY_ANALYZER_API_KEY='replace-with-secret-from-vault'
export SAP_SECURITY_ANALYZER_API_DB='/secure/state/api-scans.db'
uvicorn sap_security_analyzer.web.server:app --host 127.0.0.1 --port 8000
```

Relevant endpoints include:

- `GET /api/health`
- `GET /api/metrics`
- `GET /api/info`
- `POST /api/detect`
- `POST /api/scan`
- `GET /api/scans`
- `GET /api/scans/{scan_id}`
- `GET /api/findings/{finding_id}`
- `PATCH /api/findings/{finding_id}/workflow`
- `GET /api/report/{scan_id}`

When `SAP_SECURITY_ANALYZER_API_KEY` is set, all `/api/` endpoints require `X-API-Key`. The service also adds request IDs, rate limiting, security headers, structured request logs, durable SQLite storage, and bounded report caching.

See [Production Deployment](docs/PRODUCTION_DEPLOYMENT.md).

## Benchmarking

```bash
sap-analyzer benchmark --connector mock --runs 5 --output reports/benchmark.json
```

The benchmark records scan latency, peak Python memory, finding-count determinism, and graph size. It is intended for reproducible local comparison—not as a claim about production SAP scale.

## Repository layout

```text
sap_security_analyzer/
  analyzers/       declarative and plugin detection execution
  connectors/      bounded read-only collection adapters
  engine/          rule loading, quality checks, scan orchestration, manifest sealing
  model/           typed entities, findings, lineage, lifecycle, scans
  parsers/         secure ingestion, classification, normalization, DataStore
  persistence/     SQLite scan, finding, and workflow repository
  reporting/       HTML/PDF, SARIF, and drift reports
  risk/            contextual scoring, graph analysis, attack-path correlation
  services/        framework-neutral scan and upload services
  web/             FastAPI SPA and static assets
rules/              34 versioned YAML rules and JSON Schema
compliance/         NIST CSF 2.0, ISO 27001:2022, SOX ITGC, COBIT 2019
registries/         category and entity contracts
data/test_data/     synthetic SAP identity, authorization, parameter, and SAL data
tests/              security, correctness, workflow, API, and packaging tests
```

## Resume-ready description

**SAP Security Posture Analyzer | Python, FastAPI, SQLite, Pandas, YAML, SARIF**

- Engineered a read-only SAP identity and authorization risk platform with four connector modes, 34 versioned controls across six security domains, typed evidence lineage, and an evidence-bearing authorization graph.
- Built explainable 0–100 risk scoring, P0–P4 prioritization, behavioral security analytics, and cross-domain attack-path correlation that identified 272 findings and 30 toxic access chains in a synthetic SAP landscape.
- Implemented secure archive/upload processing, full SHA-256 dataset and artifact fingerprints, optional HMAC evidence seals, governed remediation workflows, automatic regression reopening, SARIF/CI gates, and an 81-test quality suite.

See [Resume and Interview Guide](docs/RESUME_GUIDE.md).

## Deliberate limitations

The repository includes production-oriented foundations, but it does not claim:

- Validation against a real production SAP system.
- Full SAP RFC/BAPI coverage or write-back remediation.
- Enterprise OIDC, tenant isolation, PostgreSQL, distributed job workers, or external object storage.
- Calibration of risk weights against historical incidents or confirmed fraud cases.
- Replacement of SAP GRC, SAP Cloud Identity Access Governance, SIEM, or professional control testing.

Those items require deployment-specific infrastructure, SAP credentials, representative data, and organizational governance. See [v2.1 Implementation Summary](docs/V2_1_IMPLEMENTATION_SUMMARY.md) for the exact boundary.

## License

See [LICENSE](LICENSE).
