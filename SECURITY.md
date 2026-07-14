# Security Policy and Threat Model

## Supported version

Version 2.1.x is the actively maintained project line.

## Trust boundaries

The primary trust boundary is data collection and ingestion. SAP exports, OData responses, audit logs, YAML content, uploaded files, source names, and lifecycle requests must be treated as untrusted until validated.

## Threats considered

- ZIP traversal, arbitrary overwrite, symbolic links, ZIP bombs, and oversized files.
- Malformed Excel, CSV, TSV, JSON, OData, and YAML content.
- Cross-origin pagination and server-side request redirection.
- Credential leakage through logs, object representations, manifests, or reports.
- Rule-expression code execution.
- HTML injection in reports.
- Duplicate or ambiguous table evidence.
- False drift and lifecycle state assigned to the wrong repeated finding.
- Unauthorized API access, request flooding, and unbounded upload retention.
- Evidence-manifest tampering.

## Implemented controls

- Generated safe ZIP extraction names plus traversal, absolute-path, symlink, count, size, expansion, and compression-ratio checks.
- Per-file, file-count, and combined web-upload limits.
- Duplicate-table and unsupported-override rejection.
- HTTPS-by-default, GET-only OData collection with same-origin links and response/page/row bounds.
- Secret values omitted from connector representations and evidence metadata.
- Safe YAML loading and closed declarative expression evaluation.
- HTML escaping in generated reports.
- Complete order-insensitive SHA-256 dataset fingerprints and per-artifact hashes.
- Shared stable finding fingerprints for SARIF, drift, and workflow carry-forward.
- Canonical evidence-manifest digest with optional HMAC-SHA256 seal.
- Parameterized SQLite statements and append-only workflow event records.
- Optional API key, request IDs, rate limiting, security headers, durable storage, and bounded report caching.

## Deployment guidance

The FastAPI service is a hardened single-process prototype. Production use still requires:

- TLS, authenticated reverse proxy, OIDC/OAuth2, RBAC, and tenant isolation.
- Managed database, encrypted object storage, durable workers, and backup/restore procedures.
- Malware scanning or content-disarm controls for office documents.
- Centralized logs, monitoring, alerting, and independent audit retention.
- Secret-manager integration and HMAC key rotation.
- Restricted handling of SAP identity, authorization, and audit data.
- SAP expert review of endpoints, rules, thresholds, and remediation.

Do not expose the application directly to the public internet.

## Reporting a vulnerability

Use a private repository security advisory rather than a public issue. Include affected version, reproduction steps, impact, and mitigation guidance where possible.
