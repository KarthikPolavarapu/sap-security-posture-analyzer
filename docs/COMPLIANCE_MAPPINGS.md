# Compliance Mappings — SAP Security Posture Analyzer

**Status:** v2.1 current contract
**Owner:** Project maintainers
**Purpose:** Defines how findings are linked to compliance framework controls. Specifies the source-of-truth catalog format, the validation pipeline, and the recipe for adding a new framework. Companion to `RULE_FORMAT.md` (which defines the per-rule mapping block) and `FINDINGS_SCHEMA.md` (which defines how mappings appear on a Finding).

---

## 1. Architectural decision

Compliance mapping is **per-rule, validated against a control catalog, embedded in the finding at emission time**.

There is no separate "compliance mapper" stage at runtime. The mapping is part of the rule definition, copied verbatim onto each Finding. This keeps the data plane simple and means the rule library is self-contained — rules already carry their compliance context, no external lookup required to render a report.

**What changes by framework, what doesn't:**

| Item | How it's defined | Changes per deployment? |
|---|---|---|
| Which controls exist (the catalog) | Catalog file in `compliance/` | No — comes with the framework version |
| Which framework versions are recognized | `compliance/registry.yaml` | Rare — new framework or version |
| Which rule maps to which control | Rule YAML's `compliance:` block | Yes — rule authors decide |
| How findings render against a framework | Reporting layer, computed on the fly | No |

This means: most deployments only ever touch rule YAML to adjust mappings. Framework catalogs are plumbing — shipped, not authored per customer.

---

## 2. Why a registry, not an enum

Frameworks are not closed. NIS2, DORA, PCI-DSS, HIPAA, GDPR, DSAG audit guide, and customer-internal control matrices are all real targets. An enum locks the product into a particular worldview at compile time. A registry lets the same codebase serve any organization's framework set.

Concretely: adding a framework should be a config drop, not a code change.

---

## 3. Control catalogs

Each recognized framework ships as one catalog file under `compliance/`:

```
compliance/
├── registry.yaml             # the master list of recognized frameworks
├── nist_csf_2.0.yaml
├── iso_27001_2022.yaml
├── sox_itgc.yaml
└── cobit_2019.yaml
```

### 3.1 `registry.yaml`

Master list of frameworks the system knows about. Validation reads this first.

```yaml
- id: NIST_CSF_2.0
  name: "NIST Cybersecurity Framework"
  version: "2.0"
  catalog_file: nist_csf_2.0.yaml
  enabled: true

- id: ISO_27001_2022
  name: "ISO/IEC 27001:2022"
  version: "2022"
  catalog_file: iso_27001_2022.yaml
  enabled: true

- id: SOX_ITGC
  name: "SOX IT General Controls"
  version: "2024-baseline"
  catalog_file: sox_itgc.yaml
  enabled: true

- id: COBIT_2019
  name: "COBIT 2019"
  version: "2019"
  catalog_file: cobit_2019.yaml
  enabled: true
```

The `id` is what rule YAML references in `compliance.framework`. It is a stable identifier; framework version bumps live in their own catalog file (e.g. `nist_csf_3.0.yaml` will be a separate catalog and a separate registry entry, not an in-place edit).

### 3.2 Catalog file format

```yaml
framework:
  id: NIST_CSF_2.0
  name: "NIST Cybersecurity Framework"
  version: "2.0"
  published_at: 2024-02-26
  source_url: "https://www.nist.gov/cyberframework"
  description: |
    The NIST Cybersecurity Framework provides voluntary guidance...

# Optional grouping layer — used by some frameworks (NIST, ISO)
# but not all (SOX). Reporting layer renders these as section headings.
groups:
  - id: GOVERN
    name: "Govern"
  - id: IDENTIFY
    name: "Identify"
  - id: PROTECT
    name: "Protect"
  - id: DETECT
    name: "Detect"
  - id: RESPOND
    name: "Respond"
  - id: RECOVER
    name: "Recover"

controls:
  - id: PR.AC-01
    group: PROTECT
    category: "Identity Management, Authentication, and Access Control"
    name: "Identities and credentials are managed"
    applicability: applicable    # or: not_applicable_to_sap
    description: |
      Identities and credentials for authorized devices, users,
      and processes are managed by the organization.

  - id: PR.AC-04
    group: PROTECT
    category: "Identity Management, Authentication, and Access Control"
    name: "Access permissions and authorizations are managed"
    description: |
      Access permissions and authorizations are managed,
      incorporating the principles of least privilege and
      separation of duties.

  # ... and so on for the full catalog
```

Catalog files are content, not code. Versioning a framework is publishing a new catalog file alongside the registry entry. Old catalogs remain in tree so historical findings stay readable.

---

## 4. How a rule references a control

Rules carry their own mapping block (defined in `RULE_FORMAT.md` §7). Example:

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

`control_name` is **not** carried on the rule. It is denormalized onto the Finding at emission time by looking up the catalog. This way, fixing a typo in a control name updates every future finding without touching every rule.

`relevance` is `primary` (the rule directly evidences this control) or `supporting` (the rule contributes evidence among several).

---

## 5. Validation pipeline

Performed at startup before any scan can run:

1. Parse `compliance/registry.yaml`. Every entry must point to an existing catalog file.
2. Load each enabled catalog. Validate against the catalog schema.
3. Build an in-memory map: `(framework_id, control_id) → control object`.
4. For every loaded rule, validate:
   - `compliance.framework` exists in the registry and is enabled.
   - `compliance.control_id` exists in that framework's catalog.
   - `relevance` is one of `primary`, `supporting`.
5. Rules referencing unknown frameworks or controls are rejected with a clear error and skipped. The scan continues with the remaining valid rules.

A startup report logs framework coverage — how many rules cite each framework, how many controls per framework are covered by at least one rule.

---

## 6. Coverage reporting (computed, not stored)

Coverage is a derived view, calculated on demand from rules + catalogs + findings. Three useful surfaces:

### 6.1 Rule-coverage matrix

For a given framework: every control × whether any loaded rule maps to it. Drives the "we cover 47 of 108 NIST controls" headline. Lives in the dashboard and is recomputed on each rule reload.

### 6.2 Finding-coverage matrix (per scan)

For a given scan and framework: every control × whether any finding cites it. This is the audit-evidence view. "Show me, control by control, what evidence we have."

### 6.3 Gap report

Inverse of 6.2. Controls in the framework that no finding evidences. Useful for the "what didn't we test" honesty check that mature audit reports include.

The gap report distinguishes three states explicitly:

- **Covered** — at least one rule maps to the control AND at least one finding (open or otherwise) cites it.
- **Mapped, no findings** — at least one rule maps to the control but produced no findings against the current dataset (not a gap, just clean).
- **Unmapped** — no rule cites the control. May be a real gap, or may be out of scope.
- **Not applicable** — explicitly marked in the catalog as outside the scope of SAP posture analysis (e.g. ISO A.7 Physical Security). Excluded from coverage percentages.

Not-applicable is declared per-control in the catalog file via `applicability: not_applicable_to_sap`. Reports show the count separately so coverage percentages don't get inflated or deflated by controls that were never going to apply.

### 6.4 Compliance score

Compliance is a **binary, audit-friendly** measure — a control either has clean evidence or it doesn't. Severity belongs in a separate risk view, not folded into the compliance number.

#### Per-control status

For each applicable + mapped control (i.e. `applicability != not_applicable_to_sap` AND at least one rule maps to it):

```
PASS    — no findings, or all findings are in state {resolved, accepted_risk}
FAIL    — at least one finding is in state {open, acknowledged, in_progress}
N/A     — control marked not_applicable_to_sap (excluded from scoring)
UNTESTED — no rule maps to it (excluded from scoring; surfaced separately as a gap)
```

#### Per-framework numbers

Two numbers, always shown together:

```
Compliance Score = count(PASS) / (count(PASS) + count(FAIL)) × 100
Coverage         = count(PASS + FAIL) / count(applicable_controls) × 100
```

A high score over low coverage is a partial signal. Showing both prevents the "100% compliant on the 4 things we tested" illusion that destroys credibility.

#### Why binary, not severity-weighted

Severity is a **risk** concern, not a compliance one. An auditor asks "is the control evidenced and clean?" — yes or no. A `(pass + partial × 0.5) / total` formula introduces an opaque 0.5 that's hard to defend, and a control with one open critical finding scoring "partial" rather than "fail" is wrong. The binary model also rewards remediation: resolving or formally accepting findings flips a control from FAIL to PASS, which is the behavior that motivates customers to actually fix things.

Severity gets its own surface — a separate "open findings by severity per control" view in the dashboard and reports. That's where critical-vs-low gets prioritized for triage.

#### Worked example

```
Framework:  NIST CSF 2.0
Catalog:    108 controls total
                  6 marked not_applicable_to_sap        →  102 applicable
Rule library cites:  47 of 102 applicable                →  47 mapped
Findings against those mapped controls:
                  31 controls have no findings          →  PASS
                   8 controls have only resolved/accepted →  PASS
                   8 controls have ≥1 open finding      →  FAIL
                  55 controls have no rule mapping      →  UNTESTED (gap)

Compliance Score  = 39 / (39 + 8) × 100 = 83
Coverage          = 47 / 102 × 100      = 46
```

Reports always present these together: **"83% compliance over 46% coverage."** Never the score alone.

None of these views are persisted. They're queries against the findings store joined with the catalog.

---

## 7. Adding a new framework

The recipe:

1. **Author or obtain a catalog.** Encode the framework's controls in the catalog YAML format (§3.2). For widely-used frameworks (NIS2, DORA, PCI-DSS), well-curated public catalogs exist.
2. **Register it.** Add an entry to `compliance/registry.yaml` pointing to the catalog file.
3. **Map rules to it.** Edit the relevant rule YAMLs to add `compliance:` entries citing controls from the new framework. Or write framework-specific rules.
4. **Validate.** Re-load. The startup validator will accept the new framework, run coverage analysis, and surface any mapping errors.

No code change. No migration. No engine restart needed beyond a rule reload.

---

## 8. Framework versioning

Frameworks evolve — NIST CSF went 1.0 → 1.1 → 2.0. Control IDs change between major versions (NIST 2.0 added a `GOVERN` function with new IDs).

Policy:

- A new major version of a framework is a **new catalog file** (`nist_csf_3.0.yaml`), a **new registry entry** (`NIST_CSF_3.0`), and the old catalog stays in tree.
- Rules are migrated by updating their `compliance.framework` references — either to the new framework, or both old and new during a transition window.
- Historical findings keep their original framework reference. They remain readable against the old catalog. Reports written against an older framework version still render correctly.

The cost of this approach is mild duplication. The benefit is that historical evidence never silently shifts under an auditor's feet.

---

## 9. Built-in catalogs in v1

These ship with the project:

| Framework | Version | Why it's in v1 |
|---|---|---|
| NIST CSF | 2.0 | Most flexible mapping target; widely recognized in US enterprise security. |
| ISO/IEC 27001 | 2022 | Global standard; Annex A controls map naturally to SAP findings. |
| SOX ITGC | 2024 baseline | Critical for any US public-company SAP customer; the most common audit driver. |
| COBIT | 2019 | Relevant to internal-audit and IT-governance audiences; complements ISO. |

Frameworks deliberately **not** in v1 but planned: NIS2 (EU), DORA (EU financial services), PCI-DSS 4.0 (where SAP touches cardholder data), DSAG audit guide (de facto European SAP-specific standard).

---

## 10. Open questions

1. Should rules be able to declare a `compliance.notes` field per control mapping? Sometimes the rule's relevance to a control needs justification text (helpful for auditors). Inclination: yes in v1.1.
2. Do we support automatic cross-framework mapping (e.g. "every rule mapped to NIST PR.AC-01 also implicitly maps to ISO A.5.16")? Inclination: no. Cross-walks are subjective and brittle. Each rule explicitly declares each mapping.
3. Should disabled frameworks in `registry.yaml` cause rules referencing them to fail validation, or just to be silently dropped from reports? Inclination: silent drop, with a warning. Lets you toggle a framework off without breaking rule loading.
4. Do we want to publish our rule-to-control mappings as a standalone artifact (e.g. a markdown table or a JSON export)? Probably yes for portfolio purposes — it's a strong demonstration of compliance-aware design.
5. Should we offer a severity-weighted "risk score" alongside the binary compliance score in v1.x? Inclination: yes, as a separate metric. Compliance and risk answer different questions; both are useful when clearly distinguished.
6. Should `accepted_risk` count toward PASS or be a third category (e.g. PASS_WITH_EXCEPTION)? In v1 it counts as PASS — the audit decision was made, the control is "evidenced and acknowledged." Revisit if auditors push back.
