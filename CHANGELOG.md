# Changelog

All notable changes to the SAP Security Posture Analyzer are documented here.

## 2.1.0 — 2026-07-13

### Release-hardening follow-up

- Made critical-transaction role evidence and role transaction samples deterministic across Python hash seeds, eliminating false new/resolved findings on identical rescans.
- Routed the legacy lifecycle transition method through workflow governance so evidence requirements cannot be bypassed.
- Added cross-process fingerprint regression coverage and increased the suite to 81 passing tests.

### Added

- Read-only connector framework with file-export, scheduled-drop, mock SAP, and bounded OData collectors.
- Evidence-bearing authorization graph with user entitlement path export and attack-path graph context.
- Security Audit Log telemetry model plus four behavioral detections for authentication, privileged use, account state, and privilege escalation.
- Source-artifact lineage, rule-pack fingerprints, canonical evidence-manifest digests, and optional HMAC-SHA256 seals.
- Governed finding ownership, due dates, tickets, mitigation, risk exceptions, approval, verification, and workflow event history.
- Rule JSON Schema plus lint, coverage, synthetic execution, and version-aware rule-pack diff commands.
- Graph, workflow, benchmark, manifest-verification, health, metrics, durable scan, and finding API capabilities.

### Security

- Enforced same-origin OData pagination, HTTPS by default, GET-only collection, and bounded responses/pages/rows.
- Removed password and bearer-token values from connector representations.
- Added combined upload limits, duplicate table rejection, override validation, request IDs, API-key option, process rate limiting, and browser security headers.
- Added governance invariants for accepted risk, false-positive classification, mitigation, and resolution verification.

### Fixed

- Corrected lifecycle carry-forward to match full stable finding identities rather than only rule and entity.
- Added automatic reopening and audit events for recurring mitigated/resolved findings and expired risk exceptions.
- Normalized naive telemetry timestamps to UTC and added configurable business timezones.
- Added source-artifact lineage for JSON/CSV system-parameter inputs and content classification for uploaded CSV/TSV files.
- Replaced deprecated FastAPI startup/shutdown hooks with lifespan handling.

### Validation

- Expanded the suite from 63 to 81 passing tests.
- Validated and triggered all 34 enabled rules against the synthetic landscape.
- End-to-end synthetic scan: 272 findings, 30 attack paths, 10.7/100 posture, 262 graph nodes, and 363 graph edges.

## 2.0.0 — 2026-07-13

### Added

- Explainable 0–100 contextual risk scoring with P0–P4 remediation priorities, confidence, and factor-level rationale.
- Cross-domain attack-path correlation for identity weakness, privileged access, role design, and segregation-of-duties findings.
- Defensive posture scoring, top-risk entities, failed-rule breadth, and attack-path summaries.
- SARIF 2.1.0 reporting with stable fingerprints and logical SAP entity locations.
- Scan drift comparison for new, resolved, persistent, and severity-changed findings.
- CI policy gates through `--fail-on` and `--fail-on-new` exit codes.
- Dedicated compliance scoring that separates tested coverage from control effectiveness.
- GitHub Actions, Docker packaging, Makefile workflows, threat-model documentation, and resume/interview guidance.

### Security

- Replaced unrestricted ZIP extraction with traversal, absolute-path, symlink, member-count, size, decompression, and compression-ratio defenses.
- Added per-file and web-upload size limits, upload-count limits, and bounded in-memory result retention.
- Replaced partial row sampling with complete order-insensitive SHA-256 dataset fingerprints.
- Moved the default SQLite history database out of the untrusted input directory into a user-scoped data directory.

### Changed

- Reworked CLI output around posture, priority, maximum contextual risk, attack paths, duration, and input fingerprint.
- Added `--input` compatibility, SARIF output, explicit database paths, output-directory handling, and rule validation.
- Extended the FastAPI SPA, Streamlit dashboard, and HTML/PDF reports with risk and attack-path views.
- Extracted scan orchestration and table detection into a framework-neutral service, decoupling FastAPI from Streamlit.
- Packaged rules, catalogs, registries, configuration, templates, and static assets for standard wheel installations.

### Fixed

- Corrected inaccurate per-analyzer finding totals and repeated repository queries.
- Corrected framework control semantics so unmapped controls are not reported as passed.
- Corrected system-parameter snapshot metadata so loaded JSON parameters are reported as present.
- Fixed the web analyzer metadata path that treated a property as a callable.
- Removed debug output from production paths and corrected CLI/documentation inconsistencies.

### Validation

- Expanded the automated suite from 18 to 63 passing tests.
- Validated all 30 rules and compliance mappings through the production loader.
- Verified source, editable, and wheel-installed operation, including FastAPI import and packaged resources.
- End-to-end synthetic scan: 264 findings, 30 correlated attack paths, 12.1/100 posture score, and valid JSON, HTML, and SARIF output.
