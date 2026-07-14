# Synthetic Benchmark Results

These results were produced locally with the bundled synthetic SAP landscape. They are not production SAP performance claims.

## Dataset and result shape

- 59 user records, 103 role assignments, 246 role/transaction rows, 13 authorization-value rows, 13 system parameters, and 11 normalized security events.
- 34 enabled rules across six analyzers.
- 272 findings and 30 correlated attack paths.
- Authorization graph: 262 nodes and 363 evidence-bearing edges.

## Latest three-run benchmark

```json
{
  "runs": 3,
  "duration_ms": {
    "min": 382.69,
    "median": 387.32,
    "p95": 412.53,
    "max": 412.53
  },
  "peak_memory_mib": {
    "median": 3.12,
    "max": 3.3
  },
  "finding_counts": [
    272,
    272,
    272
  ],
  "deterministic_finding_count": true,
  "deterministic_finding_set": true,
  "deterministic_dataset_fingerprint": true,
  "dataset_fingerprint": "sha256:993990979cf04b786196c724fe26bd14f9e7193761b1128a0e5a17c65b67bc36",
  "authorization_graph": {
    "nodes": 262,
    "edges": 363,
    "by_node_type": {
      "authorization_value": 13,
      "role": 29,
      "transaction": 156,
      "user": 64
    },
    "by_relation": {
      "assigned_role": 103,
      "derived_role": 1,
      "grants_authorization": 13,
      "grants_transaction": 246
    }
  }
}
```

The benchmark verifies stable finding counts, stable finding identity sets, and a stable full-dataset fingerprint across repeated runs in one process. Separate regression coverage also runs scans under different `PYTHONHASHSEED` values to catch cross-process ordering defects.
