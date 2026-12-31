# JSON report schema v1

The public [JSON Schema](../api/schema/v1.json) is the exact validation contract. `--format json` emits one document with a trailing newline. Schema v1 evolves additively: new optional fields may be added, while field meanings, units and error category values stay stable. Consumers should key on `schema_version` and ignore unknown fields where appropriate.

| Path | Meaning |
|---|---|
| `schema_version` | The string `"1"`. |
| `tool` | Name, version, commit and Go build version. |
| `run` | Stable run ID, UTC start time, duration, sanitized target, HTTP method, status, insecure flag and vantage OS/architecture. |
| `run.environment` | Optional, added in 1.3. The local setup the request ran from, collected without sending any traffic. See below. |
| `samples[]` | Ordered sample index, status, hops and optional expected-status result. |
| `samples[].hops[]` | Per-redirect and retry attempt with stable ID, URL, parent, connection ID, reuse flag, DNS, connect attempts, TLS, HTTP and error. |
| `samples[].hops[].phases` | DNS, TCP, proxy CONNECT, TLS, request write, first-byte wait, body download and total observations. Each has an ID, phase, start offset and duration. |
| `aggregates` | Per-phase count and min/median/max for repeated samples. |
| `findings[]` | Stable finding ID, rule ID/version, severity, confidence, summary, explanation, evidence observation IDs, limitations and next actions. |

Durations and start offsets ending in `_ns` are integer nanoseconds from the run's monotonic start. UTC timestamps use RFC 3339. Unavailable phase values are `null` with `unavailable_reason`; zero is a measured zero and must not be substituted for missing data. Response bodies and private keys are never included. Only an allowlist of response headers is emitted, and secrets in URLs, headers and error messages are redacted before encoding.

See [timing semantics](timing.md) and [finding rules](findings.md) for interpretation. The schema and golden fixture in `internal/report/testdata` are compatibility checks.

### `run.environment`

Reports from lagtrace 1.3 and later include this object. Older reports don't have it.

| Field | Meaning |
|---|---|
| `dns_servers` | The computer's DNS servers, from `/etc/resolv.conf` or the Windows network adapters. `null` when they could not be read, with `dns_servers_unavailable_reason`. |
| `dns_search` | Search domains from `/etc/resolv.conf`. Always `[]` on Windows. |
| `dns_ndots` | The `ndots` option (default 1). Kubernetes sets 5, which makes most names go through the search domains first. `null` on Windows. |
| `hosts_entry` | Addresses for the target's host in the hosts file, or `[]`. |
| `proxy_env` | Which of `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` and `ALL_PROXY` are set, in either case, with user names and passwords removed. lagtrace doesn't use `ALL_PROXY`. |
| `ipv4_route`, `ipv6_route` | Whether the computer has a route for each address family. `null` when unknown. |
| `ca_source` | `system`, or `file` with `--cacert`. `ssl_cert_file` and `ssl_cert_dir` show those variables when set. |

Search domains and hosts entries can name internal hosts. Check them before you share a report.

## `lagtrace tls`

`lagtrace tls --format json` follows [tls-v1.json](../api/schema/tls-v1.json) and sets `kind` to `"tls"`. Diagnose reports have no `kind` field. The `dns`, `connect_attempts`, `tls`, `error` and `findings` objects have the same shape as in a diagnose report. `phases` contains only `dns`, `tcp_connect`, `tls` and `total`.

| `client_certificate.outcome` | Meaning |
|---|---|
| `not_requested` | The server did not ask for a client certificate. |
| `no_rejection_seen` | It asked, and did not reject the connection within 250 ms. This does not prove acceptance. |
| `rejected` | It asked, then ended the connection with a TLS alert. |
| `connection_closed` | It asked, then closed the connection without an alert. |
| `unknown` | The handshake did not get far enough to tell. |

## `lagtrace dns`

`lagtrace dns --format json` follows [dns-v1.json](../api/schema/dns-v1.json) and sets `kind` to `"dns"`. `lookups` has one entry per requested record type. Each lists its `records`, the `cname_chain` that led to them, and every question sent in `queries`, with the server, transport, response code, flags and all three answer sections. TTLs are in seconds. `source` is `configured` for this computer's DNS servers, `resolver` for `--resolver` or `compared` for `--compare-resolvers`. When comparing, `lookups` has one entry per record type and server.

`system_lookup` is this computer's normal address lookup. It is `null` unless the configured servers were asked for A or AAAA records. Its `outcome` is `answered`, `not_found`, `no_response`, `cancelled` or `failed`.

| `lookups[].outcome` | Meaning |
|---|---|
| `answered` | At least one record of this type was found. |
| `no_records` | The name exists but has no record of this type. |
| `nxdomain` | The server says the name does not exist. |
| `servfail` | The server could not get an answer. |
| `refused` | The server refused the question. |
| `no_response` | No answer arrived. |
| `tcp_failed` | The UDP answer was truncated and the TCP retry failed. |
| `cname_loop` | The CNAME chain loops or is longer than 16 records. |
| `cancelled` | The command was interrupted first. |
| `failed` | The server answered with another error code. |

The `authenticated_data` flag is what the server claimed. lagtrace does not validate DNSSEC.

## `lagtrace compare`

`lagtrace compare --format json` follows [compare-v1.json](../api/schema/compare-v1.json) and sets `kind` to `"compare"`.

| Path | Meaning |
|---|---|
| `baseline`, `candidate` | `source` (`file` or `live`), `location` (the file path, `stdin` or the redacted URL), and `report`, the full diagnose report of that side after redaction. |
| `rows[]` | One compared fact: `id` (such as `dns.addrs`), `area`, `field`, the `baseline` and `candidate` values, and `state`: `same`, `changed` or `not_recorded`. A value is a string, a list of strings, or `null` when that report doesn't have it. |
| `timing[]` | Per phase: both medians, minimums and maximums, `delta_ns`, `ratio`, `notable`, and `confidence`: `high`, `low` (one side measured the phase once) or `not_measured`. |
| `findings[]` | `compare.*` findings in the same shape as diagnose findings. Evidence IDs are row IDs or `timing.<phase>`. |

See [comparing two runs](compare.md) for the rules.

## `lagtrace doctor`

`lagtrace doctor --format json` follows [doctor-v1.json](../api/schema/doctor-v1.json) and sets `kind` to `"doctor"`. `environment` has the same shape as `run.environment` above, with `hosts_entry` set to `null` because there is no target. `checks[]` lists each check with a stable `id`, a `status` (`ok`, `info`, `warn` or `fail`), a `summary` and a `detail`.

| Check ID | What it looks at |
|---|---|
| `doctor.dns_servers` | The configured DNS servers. Fails when there are none or the configuration can't be read. |
| `doctor.dns_stub` | Whether a local service answers DNS, such as systemd-resolved or Docker's embedded DNS. |
| `doctor.dns_search` | Search domains and `ndots`. Warns when `ndots` is 5 or more with search domains. |
| `doctor.hosts_file` | The hosts file and its number of entries. Fails when it exists but can't be read. |
| `doctor.proxy` | Proxy variables. Warns about `ALL_PROXY`, SOCKS proxies, and upper- and lower-case variables that differ. |
| `doctor.routes` | IPv4 and IPv6 routes. Warns when one is missing, fails when both are. |
| `doctor.ca_store` | Whether the system certificate store loads. |
| `doctor.capabilities` | The platform and what lagtrace supports on it. |

The command exits 1 when any check has status `fail`.
