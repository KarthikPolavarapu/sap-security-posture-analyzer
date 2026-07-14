# Data Ingestion Contract — SAP Security Posture Analyzer

**Status:** v2.1 current contract
**Owner:** Project maintainers
**Purpose:** Defines the exact input the Analyzer accepts. Which SAP tables, which columns, what file formats are valid, and how raw data is normalized into the canonical model that analyzers consume.

---

## 1. Why this matters

The Findings Schema is the output contract. This is the input contract.

Once locked, this contract gives analyzers a stable normalized data model to work against. Analyzers never see raw SAP exports. Adding a new ingestion source later — live RFC, audit log file, IDoc dump — means writing a new parser to the same canonical model, not changing every analyzer.

This decoupling is what makes the system extensible without rewrites.

---

## 2. Architectural shape

```
Raw input  →  Parser  →  Validator  →  DataStore (canonical)  →  Analyzers
```

- **Raw input** — SE16-exported tables as `.xlsx` or `.csv`, plus a system parameter dump.
- **Parser** — format-aware adapters that read a file and emit canonical objects.
- **Validator** — schema and completeness checks; produces fatal errors or warnings.
- **DataStore** — in-memory canonical model with typed accessors.
- **Analyzers** — read from the DataStore via interface, never from raw files.

Analyzers do not know whether the data came from SE16, RFC, or synthetic generators. That decoupling is the point.

---

## 3. Required tables (v1)

Tables are grouped by the analyzer that primarily consumes them. Some are shared across multiple analyzers.

### 3.1 User & authentication

| Table | Purpose | Used by |
|---|---|---|
| `USR02` | User master — login data, account type, lock status, password metadata | User Security, Critical Access, SoD, Role Design |
| `USR41` | Last login terminal/IP per user | User Security |
| `USH02` | Password change history | User Security |
| `USR40` | Forbidden password patterns | User Security |

### 3.2 Roles & authorizations

| Table | Purpose | Used by |
|---|---|---|
| `AGR_USERS` | User-to-role assignments with validity period | All except System Config |
| `AGR_DEFINE` | Role master — single, composite, or derived | Role Design, SoD |
| `AGR_AGRS` | Composite-role to child-role mapping | Role Design, SoD |
| `AGR_1251` | Role authorization values (object → field → value) | SoD, Critical Access |
| `AGR_TCODES` | Role-to-transaction assignments | SoD, Critical Access |

### 3.3 Authorization defaults

| Table | Purpose | Used by |
|---|---|---|
| `USOBT_C` | Authorization object proposals per transaction | Critical Access |
| `USOBX_C` | Authorization object exceptions | Critical Access |

### 3.4 Transaction reference

| Table | Purpose | Used by |
|---|---|---|
| `TSTC` | Transaction code master | Critical Access, SoD |
| `TSTCT` | Transaction descriptions (display only) | All (display) |

### 3.5 System configuration

System parameters are not strictly a table — they come from a transaction (RSPARAM / RZ11). The Analyzer accepts them in either of two formats:

- **CSV** (`system_parameters.csv`) with columns: `name`, `current_value`, `default_value`, `profile_source`.
- **JSON** (`system_parameters.json`) — a flat object: `{ "<name>": {"current_value": ..., "default_value": ..., "profile_source": ...}, ... }`.

The parser auto-detects format by extension. JSON is preferred when system params are produced programmatically; CSV is preferred when extracted directly from RSPARAM via copy-paste.

---

## 4. Required columns

Only columns the Analyzer actually consumes. Extra columns in the export are ignored — exports do not need to be trimmed.

### 4.1 USR02

| Column | Type | Notes |
|---|---|---|
| `BNAME` | string | User ID |
| `MANDT` | string | Client |
| `USTYP` | enum | Account type: `A`=Dialog, `B`=System, `C`=Comm, `S`=Service, `L`=Reference |
| `CLASS` | string | User group. Required for SUPER-group privileged-user checks. |
| `UFLAG` | int | Lock status flag (0=unlocked, others = various lock states) |
| `TRDAT` | date | Last logon date |
| `LTIME` | time | Last logon time |
| `ERDAT` | date | User creation date. Used for "created but never used" detection. |
| `ANAME` | string | Created by. Useful provenance for default/service accounts. |
| `GLTGV` | date | Account valid from |
| `GLTGB` | date | Account valid to |
| `CODVN` | string | Password hash code version (used for default-hash detection) |

### 4.2 AGR_USERS

| Column | Type |
|---|---|
| `AGR_NAME` | string (role name) |
| `UNAME` | string (user ID) |
| `FROM_DAT` | date |
| `TO_DAT` | date |

### 4.3 AGR_1251

| Column | Type |
|---|---|
| `AGR_NAME` | string |
| `OBJECT` | string (auth object) |
| `AUTH` | string (auth name) |
| `FIELD` | string |
| `LOW` | string (value or range start) |
| `HIGH` | string (range end) |
| `MODIFIED` | flag |
| `DELETED` | flag |

### 4.4 AGR_TCODES

| Column | Type |
|---|---|
| `AGR_NAME` | string |
| `TCODE` | string |

### 4.5 AGR_DEFINE

| Column | Type |
|---|---|
| `AGR_NAME` | string |
| `PARENT_AGR` | string (for derived roles) |
| `TEXT` | string (description) |

> Note: SAP does not store an explicit `AGR_TYPE` column. The canonical `Role.role_type` is **computed** during parsing:
> - `derived` if `PARENT_AGR` is non-empty
> - `composite` if the role appears in `AGR_AGRS` as a parent
> - `single` otherwise

### 4.6 AGR_AGRS

| Column | Type |
|---|---|
| `AGR_NAME` | string (composite parent) |
| `CHILD_AGR` | string |

### 4.7 system_parameters.csv

| Column | Type |
|---|---|
| `name` | string |
| `current_value` | string |
| `default_value` | string |
| `profile_source` | string (instance / default / user-defined) |

(Other tables — `USR41`, `USH02`, `USR40`, `USOBT_C`, `USOBX_C`, `TSTC`, `TSTCT` — follow the same pattern; see `tests/fixtures/` for canonical samples.)

---

## 5. File format expectations

| Format | Extension | Encoding | Notes |
|---|---|---|---|
| Excel — generic | `.xlsx` | binary | First sheet, first row is header, data from row 2. |
| Excel — SE16 export | `.xlsx` | binary | Real SE16 exports include 4 metadata rows at the top, headers on row 5, a spacer on row 6, and data from row 7. Parser detects this layout by inspecting the first cell ("SAP" or "Table:" markers) and adapts. Both layouts are supported transparently. |
| CSV | `.csv` | UTF-8 (BOM optional) | Comma delimiter; double-quote escape. `.tsv` (tab) also accepted. |
| JSON | `.json` | UTF-8 | Used for `system_parameters.json` and any pre-normalized bundles in v1.1. |

- Filenames are matched case-insensitively against expected table names.
- Multiple tables can be uploaded as a single `.zip` with one file per table.
- File names take precedence over sheet names when both are present.

---

## 6. Canonical normalized model

After parsing, data lives in a typed `DataStore` object with these accessors. Analyzers see only this shape — never raw rows.

```
DataStore
├── users()                                → Iterable[User]
├── user(user_id)                          → User | None
├── roles()                                → Iterable[Role]
├── role(role_name)                        → Role | None
├── user_role_assignments()                → Iterable[UserRoleAssignment]
├── user_role_assignments_for_user(uid)    → Iterable[UserRoleAssignment]
├── roles_for_user(user_id)                → Iterable[Role]
├── role_authorizations(role)              → Iterable[Authorization]
├── role_transactions(role)                → Iterable[str]
├── user_effective_transactions(user_id)   → Iterable[str]   # joined across composite/derived
├── transaction(tcode)                     → Transaction | None
├── parameters()                           → Mapping[str, Parameter]
└── snapshot_metadata                      → SnapshotMeta
```

The "derived" accessors (`roles_for_user`, `user_effective_transactions`, `user_role_assignments_for_user`) exist because plugin analyzers run them on hot paths — SoD detection alone would otherwise rebuild the same join thousands of times. The DataStore caches these on first access.

### Domain objects (essential fields)

```
User
├── user_id, client, account_type, lock_status
├── valid_from, valid_to
├── last_login (datetime | None)
└── password_hash_class, password_last_changed

Role
├── role_name, role_type (single | composite | derived)
├── parent_role (for derived roles)
├── child_roles (for composites)
└── description

UserRoleAssignment
├── user_id, role_name
├── valid_from, valid_to
└── is_valid_at_snapshot (computed against SnapshotMeta.snapshot_ts, not wall clock)

Authorization
├── role_name, object, auth_field
├── value, value_to (range support)
└── modified, deleted

Parameter
├── name, current_value, default_value
└── profile_source

SnapshotMeta
├── snapshot_ts (when extracted from SAP)
├── source_system (optional)
├── tables_present, tables_missing
└── warnings
```

---

## 7. Validation rules

Performed at upload time, before any analyzer runs.

### 7.1 Fatal (blocks the scan)

- Any table required by the selected analyzers is missing
- A required column is absent from a present table
- A present table has zero data rows
- Date columns fail to parse where format is recognized

### 7.2 Warnings (allows the scan, surfaced in the report)

- Row count below configurable threshold (e.g. fewer than 10 users)
- Dates outside the last 5 years
- Optional columns absent
- Encoding inconsistencies

### 7.3 Cross-table integrity

- All `AGR_USERS.UNAME` exist in `USR02.BNAME` (warn if not — orphaned assignments are themselves a finding)
- All `AGR_USERS.AGR_NAME` exist in `AGR_DEFINE.AGR_NAME`
- All `AGR_TCODES.TCODE` exist in `TSTC.TCODE` (warn)

Validation results are written to `SnapshotMeta` and surfaced in the scan report.

---

## 8. Versioning

This contract is versioned. Current: **v1.0**.

- New optional column or table → minor bump (1.x.0)
- Required column added or removed → major bump (x.0.0). Avoid.
- Renames or type changes → major bump.

Every persisted scan stores the contract version it was validated against, so future analyzer versions can check compatibility before reading historical data.

---

## 9. Adding a new security domain

The data contract, canonical model, and DataStore accessors are typed by design (see `ANALYZER_INTERFACE.md` for the rationale). A new security domain — RFC security, transport management, ICF services, audit log analysis, HANA database — is added via a small, focused recipe. None of it requires changes to existing analyzers, the engine, or the persistence layer.

### 9.1 Recipe — five things to ship

1. **Register the new entity type and category.** Add an entry to `registries/entity_types.yaml` and `registries/categories.yaml` (see `FINDINGS_SCHEMA.md` §4.9). No code change.

2. **Add the source tables to this contract.** Document the SAP tables (or other source format), their required columns, and what they map to. Append to §3 and §4 of this doc with the new domain's tables.

3. **Define the canonical domain object.** Add a typed dataclass to `model/entities/` — e.g. `RfcDestination` with the fields analyzers will reference in detection expressions (`host`, `is_registered`, `auth_method`, etc.). Keep it minimal — only fields used by rules.

4. **Write a parser.** A `parsers/<table_name>.py` module that reads the source file and emits canonical objects. Conforms to the `Parser` interface; the engine discovers it automatically by table name.

5. **Add a DataStore accessor.** A small extension to `DataStore` exposing the new collection — e.g. `data_store.rfc_destinations()`. This is the only DataStore change required.

After that:

6. **Ship rules.** YAML files under `rules/<new_category>/` declaring the new `category` and `applies_to`. Pure config.

7. **Ship an analyzer.** Either a thin subclass of `BaseAnalyzer` (if declarative rules suffice) or a custom-orchestration analyzer for graph-style logic. Plug in via the analyzer interface.

### 9.2 What you do NOT have to change

- The engine
- The Findings Schema
- Existing analyzers
- The persistence schema
- Reports or the dashboard (they discover new categories via the registry)
- The compliance mapping infrastructure
- Any other domain's parsers, rules, or analyzers

### 9.3 Why this is the right level of dynamism

A fully schema-driven DataStore (entity types registered at runtime, generic dict-based access) was considered and rejected. Reasons in `ANALYZER_INTERFACE.md` §1 — the short version: it costs static type safety, IDE autocomplete, and fast attribute access in declarative rule evaluation, in exchange for very little real benefit. SAP's security-relevant data model is bounded — adding a new typed domain object once per new domain is cheap and worth the cost. The dynamism that matters (rules, frameworks, thresholds, mappings) is config-driven; the dynamism that doesn't (data-model shape) is code-driven by design.

---

## 10. Open questions

1. Do we accept ZIP uploads in v1, or one file at a time? Inclination: ZIP, with a manifest, plus one-by-one fallback.
2. Should we accept a JSON-formatted bundle (pre-normalized) for users without SE16 access? Probably yes in v1.1.
3. Do we run only the analyzers whose required tables are present, or refuse the scan if any are missing? Inclination: run partial, with a clear UI indicator of which analyzers were skipped.
