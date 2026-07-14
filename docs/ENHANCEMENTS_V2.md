# Version 2.0 Enhancement Summary

> Historical note: this document describes the v2.0 release. The current v2.1 implementation adds connectors, authorization graphs, behavioral analytics, evidence lineage, governed workflow, and 81 passing tests. See `V2_1_IMPLEMENTATION_SUMMARY.md`.

This document records the major changes made to turn the project from a rule-driven scanner into a stronger cybersecurity engineering portfolio project.

## 1. Contextual risk scoring

Added `sap_security_analyzer/risk/scoring.py` and a serialized `RiskAssessment` model.

Each finding now includes:

- A deterministic score from 0 to 100.
- P0–P4 remediation priority.
- Risk band and evidence confidence.
- Human-readable factors explaining how the score was calculated.

The scan summary now includes a defensive posture score, failed-rule breadth, risk distribution, top findings, and highest-risk entities.

## 2. Cross-domain attack-path correlation

Added `sap_security_analyzer/risk/correlation.py`.

The correlation engine groups independent findings around an SAP identity and recognizes patterns including:

- Weak identity controls connected to privileged access.
- Privileged access connected to SoD fraud paths.
- Weak identity controls connected to conflicting business access.
- Combined identity, privilege, and fraud-enablement chains.

Role-level weaknesses are projected to assigned users without creating duplicate persisted findings. Attack-path IDs are deterministic and suitable for tracking.

## 3. SARIF 2.1.0 output and CI security gates

Added `sap_security_analyzer/reporting/sarif_report.py` and CLI support for `--format sarif`.

SARIF results include:

- Rule metadata.
- Logical SAP entity locations.
- Stable partial fingerprints.
- Severity, contextual risk, evidence, remediation, and compliance properties.

Added `--fail-on` to return a non-zero exit code when findings meet a selected severity threshold.

## 4. Real drift detection

Added `sap-analyzer diff` and `sap_security_analyzer/reporting/diff_report.py`.

The command compares two JSON scan reports and identifies new, resolved, persistent, and severity-changed findings. It supports JSON or Markdown output and a `--fail-on-new` policy gate.

This replaces the previous documentation-only drift claim with an executable workflow.

## 5. Secure ingestion boundary

Replaced unsafe ZIP extraction and weak content fingerprinting.

New controls include:

- ZIP traversal rejection.
- Symlink rejection.
- Archive size, member count, decompressed size, member size, and compression ratio limits.
- Per-file and web-upload limits.
- Upload count limits and bounded in-memory scan retention.
- Complete order-insensitive SHA-256 content fingerprints covering all rows and system parameters.

## 6. CLI and reporting improvements

- Added `--input` as an alias for `--data`.
- Added `validate-rules`.
- Added custom database path support and moved the default history database out of the untrusted input directory.
- Added output-directory handling.
- Added scan fingerprint, posture score, attack-path count, duration, priorities, and maximum group risk to CLI output.
- Added risk and attack paths to the web API, SPA, Streamlit dashboard, and HTML/PDF report.
- Fixed the web analyzer metadata bug that incorrectly called `required_tables` as a function.
- Removed debug print statements from production paths.
- Corrected per-analyzer finding counts to avoid repeated repository scans and inaccurate totals.
- Corrected system-parameter snapshot metadata so parameter JSON is represented as loaded coverage.

## 7. Quality engineering

Expanded the automated test suite from 18 to 63 passing tests.

New coverage includes:

- Risk score boundaries and factors.
- Posture summaries.
- Attack-path correlation and deterministic IDs.
- Role-to-user projection.
- SARIF structure and severity mapping.
- Finding fingerprints and drift reports.
- Full dataset fingerprint behavior.
- ZIP traversal and compression-bomb defenses.
- Input-size enforcement.
- CLI aliases, SARIF format, policy thresholds, user-scoped persistence, and API/UI decoupling.

## 8. Portfolio and deployment readiness

- Rewrote the README around architecture, measurable capabilities, threat boundaries, and operational workflows.
- Added a security threat model and responsible disclosure guidance.
- Added Docker packaging, a Makefile, and GitHub Actions CI.
- Added resume-ready bullets and interview talking points.
- Bumped the project version to 2.0.0.

## 9. Correct compliance posture semantics

Added a dedicated compliance scoring service that distinguishes control **coverage** from control **effectiveness**. A framework control is now:

- **PASS** when at least one evaluated rule maps to it and no open finding exists.
- **FAIL** when an evaluated mapped rule produced an open finding.
- **UNTESTED** when no evaluated rule maps to the control.

This removes the misleading behavior where the absence of a finding could be treated as proof that an unmapped control passed. Reports now show both score and coverage.

## 10. Installable architecture and UI decoupling

- Added runtime resource discovery for source checkouts, editable installs, standard wheel installs, containers, and explicit deployment overrides.
- Packaged all 30 YAML rules, compliance catalogs, registries, configuration, templates, CSS, and JavaScript in the wheel.
- Replaced the legacy build backend with `setuptools.build_meta`.
- Extracted table detection and scan orchestration into a framework-neutral service so FastAPI no longer imports Streamlit or triggers dashboard side effects.
- Verified the built wheel from outside the repository: version metadata, five analyzers, 30 rules, compliance catalogs, static assets, API import, and rule validation all load correctly.
