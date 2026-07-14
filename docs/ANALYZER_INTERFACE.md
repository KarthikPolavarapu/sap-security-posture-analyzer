# Analyzer Plugin Contract — SAP Security Posture Analyzer

**Status:** v2.1 current contract
**Owner:** Project maintainers
**Purpose:** Defines the contract every analyzer module implements. Adding a new analyzer (HANA security, custom code scan, audit log) is a matter of conforming to this interface, registering it, and shipping rules — no engine changes required.

---

## 1. The two layers

```
Engine
├── Discovers and registers analyzers
├── Loads rules and assigns them to analyzers by category
├── Validates each analyzer's data dependencies before run
├── Persists findings as they are yielded
└── Records per-analyzer status in scan metadata

Analyzer
├── Declares identity, version, category, table requirements
├── Receives its rule subset at construction
├── Iterates entities from the DataStore
└── Yields atomic findings — one per (rule, matched entity) pair
```

The engine knows **how** to invoke an analyzer. The analyzer knows **how to detect** findings in its domain. Neither knows about the other beyond this interface.

---

## 2. The interface

```python
class BaseAnalyzer:
    # --- identity (class-level, immutable) ---
    id: str             # unique, e.g. "user_security"
    version: str        # semver, bumped on logic changes
    category: str       # matches Finding.category

    # --- declared dependencies ---
    @property
    def required_tables(self) -> list[str]:
        """Canonical table names from the data contract."""

    # --- lifecycle ---
    def __init__(self, rules: list[Rule], config: dict | None = None) -> None:
        """Receive only the rules belonging to this analyzer."""

    def validate_inputs(self, data_store: DataStore) -> ValidationResult:
        """Confirm the DataStore has what this analyzer needs.
        Called by the engine before run(). May return warnings."""

    # ValidationResult is a dataclass:
    #   is_valid: bool
    #   errors: list[str]      # block this analyzer from running
    #   warnings: list[str]    # surface to scan metadata, allow run

    def run(self,
            data_store: DataStore,
            scan_context: ScanContext) -> Iterator[Finding]:
        """Yield atomic findings — one per (rule, entity) pair."""
```

Five things: `id`, `version`, `category`, `required_tables`, and a `run()` that yields atomic findings. That's the contract.

---

## 3. Discovery & registration

Analyzers are discovered in two ways:

1. **Built-in analyzers** — modules under `analyzers/` with a class deriving from `BaseAnalyzer` and a module-level `ANALYZER` reference. The engine imports them at startup.
2. **External analyzers** — registered via Python entry points (`sap_security_analyzer.analyzers`). Lets third-party packages add analyzers without touching the core repo.

Each analyzer has a unique `id`. Conflicts are fatal at startup.

---

## 4. Lifecycle in a scan

```
1. Engine starts a scan (creates a Scan record with id, timestamp, fingerprint)
2. Engine loads the DataStore from input
3. For each registered analyzer:
     a. analyzer.validate_inputs(data_store)
        - If required_tables missing → analyzer is skipped, scan continues
        - Warnings are recorded in scan metadata
     b. analyzer.run(data_store, scan_context)
        - Yields atomic findings
        - Each finding is persisted as it's yielded (streaming insert)
4. Engine finalizes the scan record with summary stats
```

A failing analyzer (uncaught exception during `run()`) does **not** crash the scan. The engine records the failure with a stack trace in scan metadata and continues with the remaining analyzers. Partial scans are first-class — better to surface what we did find than abort.

The engine also enforces a **per-rule timeout** (configurable, default 30s). Rules exceeding the timeout — typically misbehaving plugins — are recorded as warnings on `AnalyzerRunStatus` and skipped. The remaining rules in the same analyzer continue. See `RULE_FORMAT.md` §4.2.

---

## 5. ScanContext

The engine passes a `ScanContext` to `run()`:

```python
class ScanContext:
    scan_id: UUID
    started_at: datetime
    snapshot_ts: datetime           # from DataStore.snapshot_metadata
    input_fingerprint: str
    contract_version: str
    analyzer_config: dict           # global + per-analyzer overrides
```

The analyzer copies the relevant fields onto each Finding's `provenance` block.

---

## 6. Atomic emission requirement

Every analyzer **MUST** emit one Finding per (rule, entity) pair.

- A rule that matches 5 users → 5 Finding objects yielded, not 1.
- Each Finding has a singular `subject`.
- Aggregation is the reporting layer's job, never the analyzer's.

This restates the contract from the Findings Schema. It is non-negotiable.

---

## 7. Rule loading

The engine groups rule files by category and hands each analyzer the subset that matches its `category`. Analyzers do not scan the rule directory themselves.

```python
analyzer = UserSecurityAnalyzer(
    rules=rule_loader.load(category="user_security"),
    config={"dormancy_days": 90},
)
```

If a rule's `required_tables` reference tables the analyzer does not declare in its own `required_tables`, the rule is rejected at registration with a configuration error. Analyzers and rules must be consistent about what data they consume.

---

## 8. Declarative vs plugin rule handling

The base analyzer class provides default handlers:

- **Declarative rules** — `BaseAnalyzer` evaluates the expression against each entity from `data_store.<source>()`. The subclass inherits this without modification.
- **Plugin rules** — the rule references an external detector class. The base class loads it and delegates.

Subclasses override `run()` when their domain needs custom orchestration — for example SoD, which requires graph traversal across roles, users, authorizations, and transactions. Plugin-orchestrated analyzers are first-class and expected to be common; most security-meaningful logic lives there. Both shapes — minimal subclass that inherits `run()`, and full subclass that overrides it — are equally supported.

---

## 9. Configuration

Configuration flows top-down:

```
global config (config.yaml)
  └── per-analyzer overrides
        └── per-rule params
              └── per-detector config
```

Analyzers read **only** from `analyzer_config` (passed to `__init__`). They do not read environment variables, files, or secrets directly. Anything externally configurable lives in the engine's config layer and is injected.

---

## 10. Testing requirements

Every analyzer ships with:

1. **Unit tests** — deterministic synthetic DataStore inputs producing expected findings.
2. **Fixture set** — small CSVs in `tests/fixtures/<analyzer>/` representing canonical edge cases (a user with default password, a dormant account, an SoD conflict, etc.).
3. **Smoke test** — runs the full analyzer against a known fixture and asserts the resulting Finding count and content.

Without tests, an analyzer cannot be merged. The findings these tools produce go to auditors — false positives and silent misses both destroy credibility.

---

## 11. Versioning

- Analyzer **logic** changes (new detection patterns, fixed detection bug) → bump `analyzer.version` (semver).
- The **interface** itself is versioned at the platform level (currently 1.0). Adding optional methods is a minor bump; changing required signatures is major.

The Finding's `provenance.analyzer_version` records which analyzer version produced it. Lets you reason about whether a finding pre- or post-dates an analyzer change.

---

## 12. Example minimal analyzer

```python
class UserSecurityAnalyzer(BaseAnalyzer):
    id = "user_security"
    version = "0.4.1"
    category = "user_security"

    @property
    def required_tables(self) -> list[str]:
        return ["USR02", "USR41", "USH02"]

    # Inherits run() from BaseAnalyzer — no override needed,
    # all USR-* rules use declarative detection.
```

That's a complete analyzer. The work is in writing the rules under `rules/user_security/`, not in the Python.

---

## 13. Example custom-orchestration analyzer

For domains where declarative isn't enough:

```python
class SoDAnalyzer(BaseAnalyzer):
    id = "sod"
    version = "0.6.0"
    category = "sod"

    @property
    def required_tables(self) -> list[str]:
        return ["AGR_USERS", "AGR_DEFINE", "AGR_AGRS",
                "AGR_1251", "AGR_TCODES", "USR02"]

    def run(self, data_store, scan_context):
        # Build the user → effective-transactions graph once
        graph = build_user_capability_graph(data_store)

        for rule in self.rules:
            for user_id, conflicting_pair in detect_conflicts(graph, rule):
                yield self._build_finding(
                    rule=rule,
                    entity_id=user_id,
                    related_entities=conflicting_pair,
                    scan_context=scan_context,
                )
```

Custom orchestration is local to the analyzer. The engine does not know or care.

Plugin-driven analyzers are first-class, not an exception. Most security-meaningful logic — SoD graph analysis, effective-transaction derivation, role overlap, dormancy + privilege correlation — lives here, not in declarative rules. Expect a meaningful share of analyzers to look like the SoD example above rather than the minimal `UserSecurityAnalyzer` in §12. Both shapes are equally supported.

---

## 14. Open questions

1. Should analyzers declare a `requires_contract_version` so they refuse to run against older data contracts? Probably yes in v1.1.
2. Should we support analyzer-to-analyzer dependencies (e.g. role design uses output of SoD)? Inclination: no — keep analyzers independent. Cross-analyzer correlation lives in a future "Insights" layer.
3. Streaming vs batch persistence — `run()` returns an iterator, but does the persistence layer commit per finding or per batch? Inclination: batch with configurable size, default ~100.
