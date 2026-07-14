# Behavioral Security Analytics

## Canonical telemetry

`SAL_EVENTS` is a normalized event stream designed to accept Security Audit Log, authorization-trace, or SIEM-normalized CSV data. Common aliases are mapped into:

- Event ID and UTC timestamp.
- User and SAP client.
- Event type and outcome.
- Source address.
- Transaction.
- Object type and object name.
- Message and raw-source label.

Naive timestamps are normalized to UTC to prevent mixed-aware/naive correlation failures.

## Implemented detections

### BEH-001 — Failed logins followed by success

Correlates a threshold of failed logins with a subsequent success inside a bounded time window.

### BEH-002 — Privileged transaction outside business hours

Detects successful use of a configured privileged transaction set outside configurable hours and IANA timezone.

### BEH-003 — Activity by locked or dormant identity

Correlates successful activity with current account state and historical login age.

### BEH-004 — Privilege change followed by privileged use

Correlates a role or privilege change with privileged transaction execution within a bounded window.

## Detection-engineering boundaries

The bundled events are synthetic. Thresholds, event identifiers, timezones, and privileged transaction lists must be tuned to the target SAP release, audit configuration, business calendar, and operating model. The current rules are portfolio-quality prototypes, not a production SOC detection pack.
