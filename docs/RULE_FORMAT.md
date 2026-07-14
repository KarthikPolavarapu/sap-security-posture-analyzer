# Rule Definition Format — SAP Security Posture Analyzer

**Status:** v2.1 current contract
**Owner:** Project maintainers
**Purpose:** Defines the YAML format used to declare detection rules. Every check — user security, SoD, critical access, role design, system config — is expressed as a rule file conforming to this schema.

---

## 1. Why YAML

Rules are **content**, not code. Externalizing them keeps the analyzer codebase small and stable, lets non-developers author rules, and makes the rule library a publishable artifact in its own right (a portfolio asset that can stand alone).

YAML is human-friendly, supports multi-line strings naturally, and is the de facto standard in security tooling (Sigma, Falco, OPA-Rego, Wazuh).

---

## 2. File layout

Rules live under `rules/` organized by category:

```
rules/
├── user_security/
│   ├── USR-001-default-account-unlocked.yaml
│   ├── USR-002-dormant-account.yaml
│   └── ...
├── sod/
│   ├── SOD-P2P-001-create-vendor-and-pay.yaml
│   └── ...
├── critical_access/
├── role_design/
└── system_config/
```

One rule per file. Filename starts with the rule_id for findability.

---

## 3. Top-level fields

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Stable identifier. Format: `<DOMAIN>-<NUMBER>` or `<DOMAIN>-<SUBDOMAIN>-<NUMBER>`. |
| `version` | semver | yes | Rule definition version. Bumped when detection logic, severity, or remediation changes. |
| `enabled` | bool | yes | If false, the rule is loaded but skipped. Defaults to `true`. |
| `title` | string | yes | Short human-readable title. Supports `{placeholder}` rendering per finding. |
| `description` | string | yes | Plain-English explanation of what's detected and why it matters. |
| `severity` | enum | yes | `critical`, `high`, `medium`, `low`, `info`. |
| `severity_score` | number | optional | Numeric refinement (0–10). |
| `category` | string | yes | Validated against the categories registry. Built-in v1 set: `user_security`, `sod`, `critical_access`, `role_design`, `system_config`. See `FINDINGS_SCHEMA.md` §4.9. |
| `subcategory` | string | optional | Free-form, e.g. `default_account`, `procure_to_pay`. |
| `applies_to` | string | yes | Entity type the rule generates findings about. Validated against the entity types registry. Must match Finding `subject.entity_type`. See `FINDINGS_SCHEMA.md` §4.9. |
| `required_tables` | list[string] | yes | Canonical tables this rule needs. The engine refuses to run if any are missing. |
| `params` | object | optional | Configurable parameters (thresholds, lists). Referenced from `detection`. |
| `detection` | object | yes | The detection logic — declarative or plugin reference. |
| `finding_template` | object | yes | Defines how findings are rendered from matched entities. |
| `remediation` | object | yes | Default remediation guidance. |
| `compliance` | list[object] | optional | Mappings to compliance framework controls. |
| `references` | list[object] | optional | External references — SAP Notes, KB articles. |
| `tags` | list[string] | optional | Free-form labels for filtering. |

---

## 4. Detection block

Two detection styles, neither of which is the "default."

- **Declarative** — single-source filter with simple Boolean logic. Best for table-stakes baseline checks: a default account is unlocked, a profile parameter is below threshold, a role contains a forbidden transaction.
- **Plugin** — cross-source joins, aggregations, graph traversal, anything stateful. This is where most security-meaningful logic lives. SoD, effective-transaction derivation, dormancy + privilege correlation, role overlap analysis, system-wide ratios — all plugin.

Realistic split in practice: roughly 50/50 by rule count, but the high-value rules skew strongly toward plugins. Plugin rules are first-class, not the exception.

Resist bloating the declarative grammar — once you start adding joins, aggregations, function calls, you're rebuilding SQL inside YAML. Anything beyond a single-source Boolean filter goes plugin.

### 4.1 Declarative

```yaml
detection:
  type: declarative
  source: users           # canonical accessor name from DataStore
  expression: |
    entity.user_id in params.default_account_ids
    AND entity.lock_status == "UNLOCKED"
```

The expression is a Boolean filter evaluated against each entity returned by the source accessor. `entity` refers to the current item; `params` references the rule's `params` block.

**Supported operators:** `==`, `!=`, `in`, `not in`, `<`, `<=`, `>`, `>=`, `AND`, `OR`, `NOT`, `is null`, `is not null`, `starts_with`, `ends_with`, `contains`, `matches` (regex). No arbitrary code, no function calls, no shell-outs. The evaluator is a closed grammar — string operators were added because a meaningful share of SAP checks rely on naming conventions (custom-role prefixes `Z_` / `Y_`, transaction code patterns, parameter name matching) and forcing those into plugins for syntactic reasons would be silly.

### 4.2 Plugin

```yaml
detection:
  type: plugin
  module: analyzers.sod.detectors
  class: ProcureToPayConflictDetector
  config:
    min_amount_threshold: 0
```

The plugin class is loaded by the engine and given the `DataStore` plus the rule's `params` and `config`. It returns an iterator of `(entity, evidence_facts)` tuples where:

- `entity` is the **canonical domain object** (e.g. a `User` instance, not a dict or an ID string). The engine reads attributes from it to render `{user_id}`, `{client}`, etc. in the finding template.
- `evidence_facts` is a `dict[str, Any]` of additional facts the detector computed and wants embedded in `evidence.facts` beyond what the entity carries directly (e.g. for SoD: `{"conflicting_role_a": ..., "conflicting_role_b": ...}`).

The engine populates `evidence.source_tables` from the analyzer's `required_tables` automatically. Plugins do not set this themselves.

Plugins must be deterministic: same input → same output. No network calls, no time-sensitive logic.

The engine enforces a per-rule **timeout** (configurable, default 30s). A rule exceeding it is recorded as a warning in the scan metadata and skipped without aborting the scan. This is the safety net for misbehaving plugins — a runaway graph traversal cannot hang an entire assessment.

---

## 5. Finding template

```yaml
finding_template:
  title: "Default account {user_id} is unlocked in client {client}"
  description_override: |
    The {user_id} account, the standard SAP super-user, is unlocked
    in client {client}. This is the most common SAP initial-access vector.
  evidence_fields:
    - user_id
    - client
    - account_type
    - lock_status
    - last_login
    - password_hash_class
```

- `{name}` placeholders are filled from the matched entity's attributes plus any computed fields the detector adds.
- `description_override` overrides the rule's top-level `description` per finding when needed. If absent, the rule-level `description` is used as-is — without `{placeholder}` substitution. The top-level `description` is treated as a static rule-level statement; per-finding rendering goes through `description_override` only.
- `evidence_fields` controls which entity attributes are copied verbatim into the Finding's `evidence.facts`.

---

## 6. Remediation block

```yaml
remediation:
  summary: "Lock {user_id} and rotate the password to a strong unique value."
  steps:
    - "In SU01, set {user_id} to LOCKED"
    - "Reset the password to a 16+ character random value"
    - "Verify login/no_automatic_user_sapstar = 0"
  references:
    - title: "SAP Note 2562089"
      url: "https://launchpad.support.sap.com/#/notes/2562089"
  estimated_effort: low
```

Same templating rules as `finding_template`. Steps are rendered per finding.

---

## 7. Compliance block

```yaml
compliance:
  - framework: NIST_CSF_2.0
    control_id: PR.AC-01
    relevance: primary
  - framework: ISO_27001_2022
    control_id: A.5.16
    relevance: primary
  - framework: SOX_ITGC
    control_id: ITGC-AC-02
    relevance: primary
```

Rules carry only `framework`, `control_id`, and `relevance`. `control_name` is **not** stored on the rule — it is denormalized onto the Finding at emission time by looking up the framework's catalog (see `COMPLIANCE_MAPPINGS.md`). This way, fixing a control-name typo updates every future finding without touching every rule.

Mappings are copied directly into the Finding's `compliance.controls` array at emission time. There is no separate "mapper" stage — mapping is encoded in the rule itself.

---

## 8. Complete example — USR-001

```yaml
id: USR-001
version: 1.2.0
enabled: true
title: "Default account {user_id} is unlocked"
description: "Standard SAP default account is unlocked. Default accounts with default credentials are the most common SAP initial-access vector."
severity: critical
severity_score: 9.8
category: user_security
subcategory: default_account
applies_to: user

required_tables: [USR02]

params:
  default_account_ids: [SAP*, DDIC, EARLYWATCH, SAPCPIC, TMSADM]

detection:
  type: declarative
  source: users
  expression: |
    entity.user_id in params.default_account_ids
    AND entity.lock_status == "UNLOCKED"

finding_template:
  title: "Default account {user_id} is unlocked in client {client}"
  evidence_fields: [user_id, client, account_type, lock_status, last_login, password_hash_class]

remediation:
  summary: "Lock {user_id} and rotate the password to a strong unique value."
  steps:
    - "In SU01, set {user_id} to LOCKED"
    - "Reset the password to a 16+ character random value"
    - "Verify login/no_automatic_user_sapstar = 0"
  references:
    - title: "SAP Note 2562089"
      url: "https://launchpad.support.sap.com/#/notes/2562089"
  estimated_effort: low

compliance:
  - framework: NIST_CSF_2.0
    control_id: PR.AC-01
    relevance: primary
  - framework: ISO_27001_2022
    control_id: A.5.16
    relevance: primary
  - framework: SOX_ITGC
    control_id: ITGC-AC-02
    relevance: primary

tags: [default_account, super_user, initial_access]
```

---

## 9. Validation rules

Each rule file is validated at load time:

- Schema conforms to this format.
- `id` is unique across all rules.
- `version` is valid semver.
- `required_tables` exist in the data contract.
- `applies_to` matches an entity type from the canonical model.
- `category` matches the rule's directory and exists in the categories registry.
- `applies_to` exists in the entity types registry.
- Declarative `expression` parses cleanly.
- Plugin `module` and `class` resolve.
- `compliance.framework` values are recognized.
- `evidence_fields` exist on the entity type.

Rules failing validation are logged with the reason and skipped. They never crash a scan.

---

## 10. Versioning

- Rule **content** changes (logic, severity, remediation, compliance mapping) → bump `rule.version`.
- This **format** itself is versioned at the doc level (currently 1.0). New optional fields can be added in 1.x; required field changes are a major bump.

Every persisted Finding stores the `rule_version` it was emitted under (per the Findings Schema). Lets you reason about whether a finding pre- or post-dates a rule change.

---

## 11. Open questions

1. Do we want a `pre_filter` block to scope rules (e.g. "only evaluate this rule against productive clients")? Probably yes in v1.1 — useful but not blocking.
2. Should rules be able to declare dependencies on other rules ("only fire if SOD-P2P-001 also fires")? Inclination: no in v1, defer to a future correlation layer.
3. Do we support YAML anchors/aliases for shared remediation blocks across rules? Inclination: yes — they're standard YAML and reduce duplication.
