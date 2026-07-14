# Connector Framework

## Contract

Every connector returns a `ConnectorResult` containing a normalized `DataStore` and a `ConnectorManifest`. Connectors are collection adapters only: they may retrieve bounded data, but they do not evaluate findings or modify SAP.

```text
ReadOnlyConnector.collect() -> ConnectorResult
                                ├── DataStore
                                └── ConnectorManifest
```

The manifest records connector identity, collection time, source system, SAP client, tables, row counts, warnings, and non-secret metadata.

## Implemented connectors

### FileExportConnector

Loads a controlled directory of Excel, CSV, TSV, JSON, or ZIP exports. The secure ingestion boundary enforces file and archive limits before normalization.

### ScheduledDirectoryConnector

Selects the newest completed export directory matching a configured glob. A marker such as `.complete` prevents partially written drops from being scanned.

### MockSAPConnector

Loads the packaged synthetic landscape. It exists so the full project can be evaluated without SAP access and is explicitly marked synthetic in its manifest.

### ODataConnector

A bounded GET-only collector for SAP Gateway-style JSON collections.

Security properties:

- HTTPS required unless TLS verification is explicitly disabled for testing.
- Same-origin enforcement for endpoint and pagination URLs.
- Response-byte, page-count, and row-count limits.
- Basic or bearer authentication sourced outside reports.
- Password and bearer-token values excluded from object representations.
- No write methods.

Both OData v4 `value` / `@odata.nextLink` and legacy `d.results` / `__next` collection shapes are supported.

## Adding a connector

1. Implement a class with a stable `connector_id` and `collect()` method.
2. Bound every network, filesystem, row, page, and response operation.
3. Convert results through `DataStore.load_from_dataframes()` or another canonical loader.
4. Populate source URIs without embedding secrets.
5. Return `build_manifest(...)` metadata.
6. Add tests for bounds, authentication redaction, malformed data, and failure behavior.

## Credential policy

Credentials must be supplied through environment variables or a deployment secret manager. They must never appear in source URIs, logs, exception strings, manifests, reports, or dataclass representations.

## Current boundary

The connector framework is operational, but the repository does not claim universal SAP OData service availability. Actual endpoint definitions, authorizations, and service activation are SAP-landscape specific.
