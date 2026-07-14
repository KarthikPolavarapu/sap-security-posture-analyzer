# Production Deployment Foundations

## Included controls

The FastAPI service provides:

- Optional API-key authentication for every `/api/` route.
- Durable SQLite scan and finding storage.
- Request IDs and structured request logs.
- Per-client process-local rate limiting.
- CSP, frame, content-type, referrer, permissions, and cache headers.
- Health and bounded process metrics endpoints.
- Per-file, file-count, and combined upload limits.
- Duplicate table and invalid override rejection.
- Bounded in-memory report cache.
- Auditable workflow update endpoints.

## Required deployment controls

A real deployment should still provide:

- TLS termination and authenticated reverse proxy.
- OIDC/OAuth2 and role-based authorization.
- Tenant, SAP-system, and client isolation.
- PostgreSQL or another managed transactional database.
- Encrypted object storage for source artifacts and reports.
- Durable asynchronous job workers.
- Malware scanning and content disarm/reconstruction.
- Centralized logs, OpenTelemetry, alerting, and audit retention.
- Secret-manager integration and key rotation.
- Backup, restore, deletion, and legal-retention procedures.

## Environment variables

| Variable | Purpose |
|---|---|
| `SAP_SECURITY_ANALYZER_API_KEY` | Enables `X-API-Key` authentication |
| `SAP_SECURITY_ANALYZER_API_DB` | Durable FastAPI SQLite path |
| `SAP_SECURITY_ANALYZER_DB` | General CLI database override |
| `SAP_SECURITY_ANALYZER_RATE_LIMIT_PER_MINUTE` | Process-local request limit |
| `SAP_SECURITY_ANALYZER_MANIFEST_SIGNING_KEY` | Optional HMAC manifest key |
| `SAP_SECURITY_ANALYZER_MANIFEST_SIGNING_KEY_ID` | Non-secret key identifier |

## Trust statement

The included API is a hardened single-process prototype. It is not represented as a multi-tenant enterprise service and should not be exposed directly to the internet.
