# Authorization Graph

## Purpose

Flat findings explain individual control failures. The authorization graph explains how an identity reaches an effective capability and preserves the source evidence for every hop.

## Current graph model

```text
User
  └── assigned_role ──> Role
                           ├── contains_role ──> Child Role
                           ├── derived_role ──> Derived Role
                           ├── grants_transaction ──> Transaction
                           └── grants_authorization ──> Authorization Value
```

Each edge contains:

- Source and target keys.
- Relation type.
- Source SAP table.
- Record-level evidence reference.
- Assignment or authorization attributes where applicable.

## Algorithms

The implementation uses an in-memory directed adjacency model with bounded breadth-first traversal. It deliberately avoids a graph database because the included workload does not justify that operational dependency.

`user_entitlements(user_id)` returns bounded shortest paths to transaction and authorization-value nodes. Correlated attack paths can attach these graph explanations to identity, privilege, role-design, and SoD findings.

## Safety and scale controls

- Graph exports accept maximum-node and maximum-edge limits.
- Path traversal accepts depth and result limits.
- Missing graph endpoints are rejected during edge creation.
- CLI exports indicate truncation.

## Future extensions requiring authentic SAP data

- Profile and generated-profile inheritance.
- Authorization-object semantic grouping into business functions.
- Organizational-level constraints and field-value set reasoning.
- Cross-system trusted RFC relationships.
- Explicit mitigating-control nodes.
- Historical graph deltas and privilege-escalation paths.

These are intentionally not presented as complete without representative SAP exports and expert validation.
