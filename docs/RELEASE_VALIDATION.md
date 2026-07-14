# v2.1 Release Validation

Validation uses the bundled synthetic SAP landscape. It does not constitute production SAP certification.

## Source validation

- `ruff check .`: passed.
- `python -m compileall -q sap_security_analyzer tests`: passed.
- `pytest -q`: 81 passed.
- `sap-analyzer validate-rules`: 34 of 34 rule files loaded and validated.
- `sap-analyzer rules lint`: zero errors and zero warnings.
- `sap-analyzer rules test --require-all-triggered`: 34 of 34 enabled rules triggered.

## End-to-end scan

- 272 atomic findings.
- 30 correlated attack paths.
- 34 critical, 214 high, 23 medium, and 1 low finding.
- 10.7/100 critical defensive-posture score.
- Authorization graph: 262 nodes and 363 evidence-bearing edges.
- JSON, standalone HTML, and SARIF 2.1.0 generation validated.
- Canonical and HMAC-SHA256 evidence-manifest verification validated.

## Drift and workflow

A finding was acknowledged and assigned through the CLI, followed by an identical rescan using the same durable repository.

- Lifecycle state inherited: 1 finding.
- New findings: 0.
- Resolved findings: 0.
- Persistent findings: 272.
- Severity changes: 0.

Separate regression coverage runs scans under different `PYTHONHASHSEED` values and compares complete stable-fingerprint sets.

## Packaging

- Warning-free wheel and source-distribution build.
- Wheel installed outside the source tree in an isolated Python environment.
- Packaged registries, compliance catalogs, rule schema, all 34 rules, web assets, and synthetic test data discovered successfully.
- Installed CLI scan returned 272 findings.
- Installed API imported without Streamlit side effects.
- `pip check`: no broken requirements.

The Dockerfile was reviewed but not built during this validation because a Docker runtime was unavailable in the execution environment.
