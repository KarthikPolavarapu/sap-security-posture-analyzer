# SAP Security Posture Analyzer

Automated security assessment for SAP systems. Ingest any SAP security export, auto-classify it, run 30+ configurable security checks, and score the results against NIST CSF 2.0, ISO 27001:2022, SOX ITGC, and COBIT 2019.

Built for the workflow security auditors and SAP security teams actually follow: export tables from the system, drop them into a tool, and get an audit-ready, framework-mapped report with drill-down detail.

## Why

SAP security reviews are usually manual. An auditor exports AGR_USERS, USR02, AGR_1251 and similar tables, then spends days cross-referencing them in spreadsheets against a checklist. This tool automates that entire pass:

- No fixed input format. A content-driven intake engine identifies what each export contains using a field dictionary with 110+ column aliases, regex value-hint sampling, and three-tier confidence scoring. SAP GUI exports, raw table dumps, and renamed files all classify correctly.
- Checks are data, not code. All rules are YAML definitions organized across five domains: user security, segregation of duties, critical access, role design, and system configuration. Add a rule without touching the engine.
- Findings map to frameworks. Every finding links to specific controls in NIST CSF 2.0, ISO 27001:2022, SOX ITGC, and COBIT 2019 with per-control pass or fail scoring and coverage-aware reporting, so the output reads like an audit workpaper instead of a scanner log.
- History is first-class. Findings persist to SQLite with snapshot fingerprinting, enabling configuration-drift detection and remediation tracking across assessment cycles.

## How it works

```
SAP exports (.xlsx / .csv / .json)
        |
        v
  Intake engine        field dictionary, value-hint sampling, confidence scoring
        |
        v
  Normalizer           canonical entity model (users, roles, authorizations, params)
        |
        v
  Rule engine          30+ YAML rules across 5 security domains
        |
        v
  Compliance mapper    NIST CSF 2.0 | ISO 27001:2022 | SOX ITGC | COBIT 2019
        |
        v
  Outputs              Streamlit dashboard, PDF report, CLI, SQLite history
```

See `docs/data-flow.svg` for the full data-flow diagram and the design documents in `docs/` for the analyzer interface, rule format, findings schema, compliance mappings, and persistence model.

## Quick start

Requires Python 3.10+.

```bash
git clone https://github.com/KarthikPolavarapu/sap-security-posture-analyzer.git
cd sap-security-posture-analyzer
python -m venv venv && source venv/bin/activate
pip install -e .
```

Run an assessment against the bundled synthetic test data:

```bash
sap-analyzer scan --input data/test_data --output data/
```

Launch the dashboard:

```bash
streamlit run sap_security_analyzer/dashboard/app.py
```

The dashboard provides severity drill-down, interactive visualizations, framework scorecards, and downloadable PDF reports.

## Sample data

`data/test_data/` contains a fully synthetic SAP landscape (user master records, role definitions, authorization values, role assignments, and system parameters) seeded with realistic misconfigurations: default accounts left active, SoD conflicts, weak password parameters, and over-privileged roles. No real system data is included.

## Rule domains

| Domain | Examples |
|---|---|
| User security | default accounts, inactive users with access, password hash algorithms |
| Segregation of duties | conflicting transaction combinations at user and role level |
| Critical access | SAP_ALL, sensitive transactions, table maintenance access |
| Role design | single-transaction roles, orphaned roles, wildcard authorizations |
| System configuration | password policy, login parameters, audit log settings |

Rules live in `rules/` as YAML. The format is documented in `docs/RULE_FORMAT.md`.

## Testing

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT
