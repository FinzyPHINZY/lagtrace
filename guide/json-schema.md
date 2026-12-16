# JSON report schema v1

The public [JSON Schema](../api/schema/v1.json) is the exact validation contract. `--format json` emits one document with a trailing newline. Schema v1 evolves additively: new optional fields may be added, while field meanings, units and error category values stay stable. Consumers should key on `schema_version` and ignore unknown fields where appropriate.

| Path | Meaning |
|---|---|
| `schema_version` | The string `"1"`. |
| `tool` | Name, version, commit and Go build version. |
| `run` | Stable run ID, UTC start time, duration, sanitized target, HTTP method, status, insecure flag and vantage OS/architecture. |
| `samples[]` | Ordered sample index, status, hops and optional expected-status result. |
| `samples[].hops[]` | Per-redirect and retry attempt with stable ID, URL, parent, connection ID, reuse flag, DNS, connect attempts, TLS, HTTP and error. |
| `samples[].hops[].phases` | DNS, TCP, proxy CONNECT, TLS, request write, first-byte wait, body download and total observations. Each has an ID, phase, start offset and duration. |
| `aggregates` | Per-phase count and min/median/max for repeated samples. |
| `findings[]` | Stable finding ID, rule ID/version, severity, confidence, summary, explanation, evidence observation IDs, limitations and next actions. |

Durations and start offsets ending in `_ns` are integer nanoseconds from the run's monotonic start. UTC timestamps use RFC 3339. Unavailable phase values are `null` with `unavailable_reason`; zero is a measured zero and must not be substituted for missing data. Response bodies and private keys are never included. Only an allowlist of response headers is emitted, and secrets in URLs, headers and error messages are redacted before encoding.

See [timing semantics](timing.md) and [finding rules](findings.md) for interpretation. The schema and golden fixture in `internal/report/testdata` are compatibility checks.
