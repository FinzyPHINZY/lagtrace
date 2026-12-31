# Comparing two runs

`lagtrace compare` puts two `diagnose` runs side by side and says what differs and whether it matters.

```sh
lagtrace compare --baseline laptop.json --candidate container.json
lagtrace compare --baseline https://staging.example.com/health --candidate https://example.com/health
lagtrace compare --baseline laptop.json --candidate https://example.com/health
```

## Inputs

`--baseline` and `--candidate` are both required. Each one is:

- a saved report from `lagtrace diagnose --format json -o file.json`;
- `-` to read a saved report from stdin (one side at most);
- an `http://` or `https://` URL to measure now.

A live side takes the same request flags as `diagnose` (method, headers, timeouts, `--resolver`, `--cacert`, `--proxy` and so on), applied to both live sides. `--samples` defaults to 3 for `compare`. The baseline runs all its samples before the candidate starts. When both sides are saved reports, request flags are rejected because there is nothing to send.

A saved report must be a diagnose report with schema version 1 and at most 64 MB. `dns` and `tls` reports are rejected. Reports from older versions of lagtrace work, but they don't have the [environment section](json-schema.md#runenvironment), so those rows show as "not recorded".

## What is compared

Each fact is marked `same`, `changed` or `not_recorded`.

| Area | Facts |
|---|---|
| `run` | target, method, status, number of samples, lagtrace version, OS and architecture |
| `env` | DNS servers, search domains, `ndots`, hosts file entry for the target, proxy variables, IPv4 and IPv6 routes, certificate source |
| `dns` | lookup path (system or `--resolver`), server, resolved addresses, CNAME chain |
| `connect` | address family that connected, number of failed attempts |
| `tls` | version, ALPN, whether the certificate was trusted, the verification error, leaf certificate fingerprint and issuer, days until expiry |
| `http` | protocol, status code, proxy used, error and the phase it happened in |
| `redirects` | the URLs of the redirect chain |

DNS, connection, TLS and HTTP facts come from the last hop of every sample. When samples differ inside one report, the row lists every value seen.

## Timing

The timing table shows the median of each phase on both sides, from the report's `aggregates`. A change is marked notable (`!`) only when all three hold:

- the medians differ by at least 20 ms;
- one median is at least 1.5 times the other;
- the fastest and slowest samples of the two sides don't overlap.

When one side measured a phase only once, the overlap test is skipped and the row is marked `~`, low confidence. Later samples reuse the connection, so DNS, TCP and TLS are measured once per run even with `--samples 3`. A low-confidence change is reported as information, never as a warning.

## Findings

| Rule ID | Severity | When |
|---|---|---|
| `compare.outcome_differs` | error | One run succeeded and the other failed. Names the phase and error of the failing run. |
| `compare.phase_slower` | warning (information at low confidence) | A notable slower phase. When only the wait for the first byte moved, it says the extra time is on the server or behind it. |
| `compare.phase_faster` | information | A notable faster phase. |
| `compare.dns_differs` | warning (information for different hosts) | The resolved addresses or CNAME chain differ. Mentions different DNS servers, search domains, `ndots` or hosts file entries when they also differ. |
| `compare.tls_differs` | warning (information when only the certificate differs between two hosts) | TLS version, ALPN, trust, verification error or leaf certificate differ. |
| `compare.http_differs` | warning | Protocol, status code or error differ. |
| `compare.environment_differs` | information | The DNS, proxy, route or certificate settings of the two computers differ. |
| `compare.target_differs` | information | The targets or methods differ, as expected for staging and production. |

A comparison shows what differed. It cannot prove which difference caused a problem.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No warning or error findings. |
| 1 | At least one warning or error finding. |
| 2 | Invalid input: missing flags, both sides on stdin, a file that can't be read, a report of the wrong kind or schema version. |
| 3 | Internal error. |
| 130 | Interrupted while measuring a live side. |

## JSON

`--format json` follows [compare-v1.json](../api/schema/compare-v1.json) and sets `kind` to `"compare"`. `baseline` and `candidate` give the source (`file` or `live`), the location, and the full redacted diagnose report. `rows`, `timing` and `findings` hold the comparison. Durations ending in `_ns` are integer nanoseconds, and `null` means not measured.
