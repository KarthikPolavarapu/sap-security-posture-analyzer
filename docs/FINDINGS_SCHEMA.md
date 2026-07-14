# Findings Schema — SAP Security Posture Analyzer

**Status:** v2.1 current contract
**Owner:** Project maintainers
**Purpose:** Defines the canonical shape of a Finding — the central data object every analyzer produces, every report consumes, and every future feature attaches to.

---

## 1. Why this matters

A Finding is the spine of the entire system. Get it right once and every later capability — scan history, drift detection, remediation tracking, compliance reporting, integrations — plugs in cleanly. Get it wrong and every new feature triggers a refactor.

This document is the contract. Analyzers MUST produce findings matching this schema. Reports, dashboards, and exporters MUST consume findings using only these fields.

---

## 2. Top-level structure

A Finding is an immutable object plus a mutable lifecycle state. The discovery facts (what was found, where, with what evidence) never change after creation. The lifecycle (acknowledged, resolved, accepted) evolves over time.

```
Finding
├── identity        (immutable)
├── classification  (immutable)
├── subject         (immutable)
├── evidence        (immutable)
├── remediation     (immutable, may be enriched)
├── compliance      (immutable, may be enriched)
├── lifecycle       (mutable)
└── provenance      (immutable)
```

---

## 3. Atomicity & Grouping

The Finding is the **atomic unit**. One finding = one (rule, entity) pair. This is the storage contract and is non-negotiable.

If a single rule applies to N entities — e.g. three default accounts are unlocked — the system emits N atomic findings, not one finding with three subjects.

### Why atomic

- **Lifecycle is per entity.** SAP\* may be `resolved` while DDIC is `accepted_risk` and EARLYWATCH is still `open`. A single grouped record cannot represent three concurrent lifecycle states.
- **Remediation is per entity.** Tracking who has been fixed and who has not requires per-instance identity.
- **Drift detection across scans** depends on stable atomic identity. "Did this exact finding persist into the next scan?" is unanswerable on grouped records.
- **Compliance evidence is per occurrence.** Auditors ask for every instance, not for a rule with a list.

### Grouping is a view, never a stored object

When the dashboard or a report needs to present findings by rule, it computes a `FindingGroup` on the fly:

```
FindingGroup (computed, not persisted)
├── rule_id
├── rule_title
├── severity         (canonical from rule)
├── category / subcategory
├── total_count
├── state_summary    { open: 2, resolved: 1, accepted_risk: 1 }
├── members          [finding_id, finding_id, ...]
└── aggregated_remediation   (typically identical across members)
```

Groups are queries, not records. They never enter persistence.

### Where atomic vs. grouped applies

| Surface | Mode |
|---|---|
| Findings store (SQLite) | atomic only |
| Analyzer output | atomic only |
| Dashboard default view | grouped by rule, expandable to atomic |
| Executive report summary | grouped |
| Detailed report appendix | atomic |
| API / export | both modes, selectable via parameter |

### The trap

Do **not** add an `affected_entities` array to the Finding schema as a convenience field. It looks innocent and immediately breaks the atomic contract — every later feature that depends on per-entity lifecycle, remediation, or drift detection will have to reverse-engineer it.

`subject` is strictly singular. `subject.related_entities` exists only for genuinely related contextual entities (e.g. the two roles that participate in an SoD conflict), not for "other instances of the same finding."

---

## 4. Field definitions

### 4.1 Identity

| Field | Type | Required | Description |
|---|---|---|---|
| `finding_id` | UUID v4 | yes | Unique identifier for this specific finding instance. Generated at creation. Never reused. |
| `rule_id` | string | yes | Stable identifier of the rule that produced it. Format: `<DOMAIN>-<NUMBER>`, e.g. `USR-001`, `SOD-P2P-003`, `CFG-018`. |
| `rule_version` | string | yes | Semver of the rule definition at time of detection. e.g. `1.2.0`. Lets you tell whether a finding came from an old or updated rule. |

### 4.2 Classification

| Field | Type | Required | Description |
|---|---|---|---|
| `title` | string | yes | One-line human-readable summary. e.g. `"User SAP* is unlocked with default password"`. |
| `description` | string | yes | Plain-English explanation of what was detected and why it matters. 1-3 sentences. |
| `severity` | enum | yes | One of `critical`, `high`, `medium`, `low`, `info`. |
| `severity_score` | number (0–10) | optional | Numeric score using a CVSS-style scale, if a finer ranking is needed. Optional in v1. |
| `category` | string | yes | Top-level domain. Validated against the **categories registry** (see §4.9). Built-in v1 set: `user_security`, `sod`, `critical_access`, `role_design`, `system_config`. New categories (e.g. `rfc_security`, `audit_log`, `transport`) are added via the registry without code changes. |
| `subcategory` | string | optional | Narrower grouping within the category, e.g. `default_account`, `procure_to_pay`, `password_policy`. |
| `tags` | array of strings | optional | Free-form labels propagated from the rule's `tags` array at emission. Used for cross-cutting filtering (e.g. `initial_access`, `super_user`, `default_account`). Indexed in persistence (`PERSISTENCE.md` §4.2). |

### 4.3 Subject (what the finding is about)

A finding always attaches to a single concrete entity. Free-text descriptions of the entity are not enough — remediation, deduplication, and reporting all depend on a structured, singular subject.

| Field | Type | Required | Description |
|---|---|---|---|
| `subject.entity_type` | string | yes | Validated against the **entity types registry** (see §4.9). Built-in v1 set: `user`, `role`, `composite_role`, `transaction`, `auth_object`, `parameter`, `system`. New entity types are added via the registry; each requires a corresponding typed model class in the canonical model (see `DATA_CONTRACT.md`). |
| `subject.entity_id` | string | yes | The natural key of the entity, e.g. user ID `JDOE`, role name `Z_FI_AP_CLERK`, parameter name `login/min_password_lng`. |
| `subject.entity_name` | string | optional | Human-friendly label if different from `entity_id`. |
| `subject.related_entities` | array | optional | Secondary entities relevant to this single finding (e.g. for SoD: the two conflicting roles). Each entry has `entity_type` + `entity_id`. NOT to be used for "other entities with the same problem." |

### 4.4 Evidence (the proof)

Structured key/value evidence. Never free-text only. An auditor or engineer must be able to verify the finding from the evidence alone.

| Field | Type | Required | Description |
|---|---|---|---|
| `evidence.source_tables` | array | yes | List of SAP tables the evidence was derived from, e.g. `["USR02", "AGR_USERS"]`. |
| `evidence.facts` | object | yes | Key-value structured facts supporting the finding. Schema varies per rule. |
| `evidence.snapshot_ts` | ISO 8601 | yes | When the underlying data was extracted from SAP. |

Example `evidence.facts` for `USR-001 (default account active)`:
```json
{
  "user_id": "SAP*",
  "account_type": "DIALOG",
  "lock_status": "UNLOCKED",
  "last_login": "2026-04-15T08:32:00Z",
  "password_hash_class": "DEFAULT_HASH"
}
```

### 4.5 Remediation

| Field | Type | Required | Description |
|---|---|---|---|
| `remediation.summary` | string | yes | Short action statement. e.g. `"Lock SAP* in all productive clients and rotate password to a strong unique value."` |
| `remediation.steps` | array of strings | optional | Numbered steps if the fix is multi-stage. |
| `remediation.references` | array of objects | optional | Links to SAP Notes, KB articles, internal runbooks. Each: `{title, url}`. |
| `remediation.estimated_effort` | enum | optional | `low`, `medium`, `high` — for prioritization. |

### 4.6 Compliance mapping

| Field | Type | Required | Description |
|---|---|---|---|
| `compliance.controls` | array of objects | yes | One entry per mapped control. May be empty for findings with no framework mapping yet. |

Each control entry:
```json
{
  "framework": "NIST_CSF_2.0",   // validated against compliance/registry.yaml at startup
  "control_id": "PR.AC-01",
  "control_name": "Identities and credentials are managed",
  "relevance": "primary"          // enum: primary | supporting
}
```

### 4.7 Lifecycle (mutable)

The only part of a finding that changes after creation. State is per-entity, which is the entire point of the atomic model.

| Field | Type | Required | Description |
|---|---|---|---|
| `lifecycle.state` | enum | yes | `open`, `acknowledged`, `in_progress`, `resolved`, `accepted_risk`, `false_positive`. |
| `lifecycle.state_updated_at` | ISO 8601 | yes | When state last changed. |
| `lifecycle.state_updated_by` | string | optional | Username or system actor who changed the state. |
| `lifecycle.notes` | array of objects | optional | Audit trail of comments. Each: `{ts, author, text}`. |
| `lifecycle.due_date` | ISO 8601 | optional | Target resolution date. |

### 4.8 Provenance

Tracks how the finding came into being. Critical for reproducibility and for tracking whether a finding pre- or post-dates a rule change.

| Field | Type | Required | Description |
|---|---|---|---|
| `provenance.scan_id` | UUID | yes | The scan run that produced this finding. |
| `provenance.analyzer_id` | string | yes | The analyzer module that emitted it. e.g. `user_security`. |
| `provenance.analyzer_version` | string | yes | Semver of the analyzer. |
| `provenance.created_at` | ISO 8601 | yes | When the finding object was instantiated. |
| `provenance.input_fingerprint` | string | optional | Hash of the input data used. Lets you detect "this finding came from the same export as that one." |
| `provenance.schema_version` | string | yes | Findings Schema version this finding was written under. Engine-injected at emission. Required for forward compatibility when reading historical findings. |

### 4.9 Extension registries

`category` and `subject.entity_type` are open strings, not closed enums. Each is validated at load time against a registry file shipped with the project:

```
registries/
├── categories.yaml
└── entity_types.yaml
```

**`categories.yaml`** — minimal example:
```yaml
- id: user_security
  display_name: "User Security"
  description: "Authentication, account lifecycle, and privilege risks"
  sort_order: 10
- id: sod
  display_name: "Segregation of Duties"
  sort_order: 20
- id: rfc_security        # added later — no enum bump
  display_name: "RFC Security"
  sort_order: 60
```

**`entity_types.yaml`** — minimal example:
```yaml
- id: user
  model_class: model.entities.User
  data_store_accessor: users
- id: role
  model_class: model.entities.Role
  data_store_accessor: roles
- id: rfc_destination     # added with the rfc_security domain
  model_class: model.entities.RfcDestination
  data_store_accessor: rfc_destinations
```

**Why this matters:** adding a new security domain (RFC, transport, ICF services, audit log) is a registry update plus a parser plus rules — never an enum bump, never a schema migration. The registries are themselves versioned and live in source control alongside the code. Validation rules ensure every persisted finding's `category` and `entity_type` reference a registered identifier at the time the finding was created.

`severity` remains a closed enum. The risk taxonomy is intentionally fixed; an open severity scale erodes consistency across rules.

---

## 5. Complete example

```json
{
  "finding_id": "f4c1a8e0-9b1d-4f2c-8a52-1a3e09b7f2c1",
  "rule_id": "USR-001",
  "rule_version": "1.2.0",

  "title": "Default account SAP* is unlocked in productive client",
  "description": "The standard SAP super-user account SAP* is active and unlocked in client 100. SAP* with a default or weak password is the most common initial-access vector in SAP environments.",
  "severity": "critical",
  "severity_score": 9.8,
  "category": "user_security",
  "subcategory": "default_account",

  "subject": {
    "entity_type": "user",
    "entity_id": "SAP*",
    "entity_name": "SAP Super User",
    "related_entities": [
      { "entity_type": "system", "entity_id": "PRD-100" }
    ]
  },

  "evidence": {
    "source_tables": ["USR02"],
    "facts": {
      "user_id": "SAP*",
      "client": "100",
      "account_type": "DIALOG",
      "lock_status": "UNLOCKED",
      "last_login": "2026-04-15T08:32:00Z",
      "password_hash_class": "DEFAULT_HASH"
    },
    "snapshot_ts": "2026-04-28T03:00:00Z"
  },

  "remediation": {
    "summary": "Lock SAP* in all productive clients and rotate the password to a strong unique value.",
    "steps": [
      "In SU01, set SAP* to LOCKED in client 100",
      "Reset the password to a 16+ character random value",
      "Verify the parameter login/no_automatic_user_sapstar = 0 is set",
      "Document the change in your access management ticket system"
    ],
    "references": [
      { "title": "SAP Note 2562089 - SAP* user", "url": "https://launchpad.support.sap.com/#/notes/2562089" }
    ],
    "estimated_effort": "low"
  },

  "compliance": {
    "controls": [
      { "framework": "NIST_CSF_2.0", "control_id": "PR.AC-01", "control_name": "Identities and credentials are managed", "relevance": "primary" },
      { "framework": "ISO_27001_2022", "control_id": "A.5.16", "control_name": "Identity management", "relevance": "primary" },
      { "framework": "SOX_ITGC", "control_id": "ITGC-AC-02", "control_name": "Privileged account management", "relevance": "primary" }
    ]
  },

  "tags": ["default_account", "super_user", "initial_access"],

  "lifecycle": {
    "state": "open",
    "state_updated_at": "2026-04-28T03:00:14Z"
  },

  "provenance": {
    "scan_id": "5b3fa241-7e88-4d9c-9c0e-6c7a02b1e5d8",
    "analyzer_id": "user_security",
    "analyzer_version": "0.4.1",
    "created_at": "2026-04-28T03:00:14Z",
    "input_fingerprint": "sha256:9af3e2c1...",
    "schema_version": "1.0"
  }
}
```

---

## 6. Design principles

1. **Atomic, not grouped.** One finding per (rule, entity). Grouping is a presentation concern, never a storage concern. See section 3.
2. **Immutable discovery, mutable lifecycle.** What was found never changes. What we're doing about it does.
3. **Structured over free-text.** Evidence and subject are key/value, not paragraphs. Auditors verify, tools deduplicate, dashboards filter.
4. **Stable IDs.** `rule_id` lets you say "all instances of USR-001 across scans." `finding_id` lets you say "this exact occurrence."
5. **Versioned rules and analyzers.** Lets you reason about whether a finding came before or after a rule change.
6. **Optional fields fail open.** Anything marked optional should default to absent — never to a placeholder string. Reports must handle absence gracefully.
7. **Forward-compatible.** Add new fields as optional, never remove or repurpose existing ones. Schema breaking changes require a major version bump.

---

## 7. Versioning policy

This schema itself is versioned. Current: **v1.0**.

- **Patch (1.0.x):** clarifications, doc fixes, no field changes.
- **Minor (1.x.0):** new optional fields, new enum values, new control frameworks.
- **Major (x.0.0):** required field changes, removals, type changes. Avoid.

Every persisted finding stores the schema version it was written under, so future versions of the analyzer can read older findings.

---

## 8. What's deliberately NOT in v1

These are real concerns but kept out of the v1 schema to avoid premature complexity. Each is a candidate for a minor version bump when needed:

- **Mitigating controls** — for SoD, the concept that a conflict is acceptable because of a compensating control. Add later.
- **Asset criticality** — risk weighting based on how critical the affected system is. Add when multi-system support exists.
- **Detection confidence** — useful when ML-based detections enter the picture. Not relevant for rule-based v1.
- **Cross-finding relationships** — "this finding caused that finding." Useful for threat detection. Defer.

---

## 9. Open questions

Things to revisit before declaring this v1 final:

1. ~~Should `severity` enum include `info`?~~ **Resolved:** yes. `info` covers non-risk observations (dormant accounts not yet risky, metadata findings, etc.) and shipping without it forces awkward severity inflation.
2. ~~Do we need a `tags` array on findings?~~ **Resolved:** yes, in v1. Propagated from the rule's `tags` at emission. Cheap to add now; expensive to backfill later.
3. Should `evidence.facts` have a per-rule sub-schema? Probably yes eventually, via JSON Schema referenced by `rule_id`. Defer.
