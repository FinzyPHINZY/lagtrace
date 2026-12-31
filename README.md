# lagtrace

**Find out why an API is slow or failing, from your terminal, without guessing which part of the network is to blame.**

![lagtrace diagnosing a slow API](assets/demo.gif)

[![CI](https://github.com/FinzyPHINZY/lagtrace/actions/workflows/ci.yml/badge.svg)](https://github.com/FinzyPHINZY/lagtrace/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Homebrew](https://img.shields.io/badge/Homebrew-available-FBB040?logo=homebrew&logoColor=white)](https://github.com/FinzyPHINZY/homebrew-tap)
[![Scoop](https://img.shields.io/badge/Scoop-available-6080C0)](https://github.com/FinzyPHINZY/scoop-bucket)
[![Linux](https://img.shields.io/badge/Linux-supported-2D2D2D?logo=linux&logoColor=white)](#linux)
[![macOS](https://img.shields.io/badge/macOS-supported-000000?logo=apple&logoColor=white)](#macos)
[![Windows](https://img.shields.io/badge/Windows-supported-0078D4?logo=windows&logoColor=white)](#windows)

```text
$ lagtrace diagnose https://api.example.com/orders
```

## The problem

"The API is slow" is one of the most common and least precise bug reports in software. The delay could sit in any of half a dozen places: DNS resolution, the TCP connection, a corporate proxy, the TLS handshake, the server thinking, or the response body crawling over the wire. Each layer has its own tool (`dig`, `curl -w`, `openssl s_client`, `traceroute`), each with its own output format, and none of them tell you how their numbers relate.

So engineers guess. They flush DNS caches, restart pods, blame the network team, or roll back a deploy, often before anyone has measured where the time actually went.

## What lagtrace does

One command runs a coordinated diagnostic against a URL and answers three questions:

1. **Where did the time go?** Every phase (DNS, TCP connect, proxy CONNECT, TLS, request write, wait for first byte, body download) is measured on a single monotonic clock and shown as a waterfall.
2. **What does that suggest?** Seventeen versioned finding rules turn the measurements into plain-language findings, such as "waiting for first byte dominates" or "IPv6 failed and the client fell back to IPv4".
3. **How sure can we be?** Every finding cites the exact observations it is based on, states its confidence and limitations, and suggests a next command to run.

That last point is the core design principle: **lagtrace separates observed facts from hypotheses.** Client-side timing can show that the server took 900 ms to send its first byte; it cannot prove the database was the cause, so lagtrace never claims that.

Here is a real run against the local slow-server lab included in this repository:

```text
$ lagtrace diagnose --cacert examples/lab/bin/ca.pem https://127.0.0.1:18081/
GET https://127.0.0.1:18081/ → 200 OK · HTTP/2.0 · 127.0.0.1:18081 (IPv4)

  DNS lookup                —
  TCP connect          494 µs
  Proxy CONNECT             —
  TLS handshake          8 ms  TLS 1.3 · h2 · cert valid 364 days
  Request write        310 µs
  Wait (first byte)   1202 ms
  Body download        127 µs  2 bytes
  ─────────────────────────
  Total               1211 ms

Findings
  ● Waiting for first byte dominates (99% of total) [warning · confidence: high]
```

The network was fine. The connection and handshake took milliseconds, and the server spent 1.2 seconds before responding. That is the difference between "investigate the application" and an afternoon spent changing DNS settings.

## Real-world examples

**A deploy makes checkout slow.** ✅ *Supported today.* Run `lagtrace diagnose` against the checkout endpoint. If DNS, TCP and TLS are unchanged but first-byte wait jumped from 80 ms to 900 ms, the regression is on the server or its upstream path, not the network. Use `--samples 10` to see whether it persists on warm connections.

**An API works on a laptop but fails in a container.** ✅ *Supported today.* Save a report on the laptop with `lagtrace diagnose -o laptop.json`, then run `lagtrace compare --baseline laptop.json --candidate <url>` inside the container. It shows which phase failed or slowed down, and whether the two sides used different DNS servers, search domains, hosts entries, proxy variables or routes. `lagtrace doctor` checks each side's setup on its own. See the [container walkthrough](guide/container.md).

**A custom domain breaks after a DNS or certificate change.** ✅ *Supported today.* `lagtrace dns` shows which DNS server answered, the records, their TTLs and any CNAME chain. With `--compare-resolvers` it shows whether several resolvers agree, and it warns when the computer's own lookup differs from DNS. `lagtrace tls` checks the certificate's trust, names and expiry without sending a request. `diagnose` reports the same DNS answers and certificate checks during a real request, all without turning verification off.

## Engineering highlights

- **Accurate, honest timing.** One monotonic clock across all phases. A phase that did not happen is reported as unavailable, never as zero. Phase timings are checked against `curl` on local fixtures within stated tolerances.
- **Happy Eyeballs dialing** (RFC 8305) with evidence for every connection attempt, so a broken IPv6 path shows up instead of silently costing 250 ms.
- **Evidence-linked findings.** Each finding has a stable rule ID and version, severity, confidence, the observation IDs that support it, its limitations, and next steps. There are no opaque scores.
- **Safe by default.** TLS verification is on unless explicitly disabled, and `--insecure` runs are visibly marked. Credentials in URLs, headers and error messages are redacted before output. Hostile server strings are escaped so they cannot inject terminal control sequences. Unsafe HTTP methods require `--allow-unsafe`.
- **A stable machine contract.** `--format json` emits a versioned [JSON Schema](api/schema/v1.json) document with integer-nanosecond timings, suitable for scripts and CI.
- **Tested like infrastructure.** Unit tests run against local DNS, TLS, HTTP/2 and proxy fixtures, with goroutine-leak, cancellation and resource checks. A Docker lab reproduces sixteen failure scenarios. CI runs on Linux, macOS and Windows.
- **Live in the terminal, plain in scripts.** Interactive terminals watch the waterfall fill in phase by phase, then get a styled report. Pipes, files and JSON output stay plain and stable.
- **Lightweight.** A `diagnose` run takes about 10 ms and 10 MiB of memory on local HTTP targets, and about 20 ms and 14 MiB over HTTPS ([measurements](guide/performance.md)).
- **Local-first.** A single static Go binary with no account, telemetry or hosted service, distributed through Homebrew, Scoop, `.deb`/`.rpm`, install scripts and `go install`.

## Install

Install lagtrace using one of the channels below. For guided macOS and Windows installation with a local verification check, see [Manual install](guides/manual-install.md).

### Linux

```sh
brew install FinzyPHINZY/tap/lagtrace
curl -fsSL https://raw.githubusercontent.com/FinzyPHINZY/lagtrace/main/install.sh | sh
sudo apt install ./lagtrace_*.deb       # downloaded .deb
sudo dnf install ./lagtrace_*.rpm       # downloaded .rpm
```

### macOS

```sh
brew install FinzyPHINZY/tap/lagtrace
curl -fsSL https://raw.githubusercontent.com/FinzyPHINZY/lagtrace/main/install.sh | sh
```

### Windows

```powershell
scoop bucket add lagtrace https://github.com/FinzyPHINZY/scoop-bucket
scoop install lagtrace
irm https://raw.githubusercontent.com/FinzyPHINZY/lagtrace/main/install.ps1 | iex
```

### Any OS

```sh
go install github.com/FinzyPHINZY/lagtrace/cmd/lagtrace@latest
```

You can also download a release archive manually. Verify its SHA-256 digest against `checksums.txt`. A browser-downloaded macOS binary may need `xattr -d com.apple.quarantine lagtrace`. On Windows, use “More info → Run anyway” if SmartScreen warns about a browser-downloaded binary.

## Usage

```sh
lagtrace diagnose https://api.example.com/orders
lagtrace diagnose --samples 5 https://api.example.com/orders     # cold vs warm connections
lagtrace diagnose --format json -o report.json https://example.com
lagtrace dns example.com --type MX,TXT                           # DNS records, and which server answered
lagtrace dns example.com --compare-resolvers 1.1.1.1,8.8.8.8     # do two resolvers agree?
lagtrace tls example.com                                         # certificate and TLS check, no request sent
lagtrace tls 192.0.2.10:8443 --sni api.example.com               # check one server directly
lagtrace compare --baseline laptop.json --candidate https://api.example.com/orders   # what differs here?
lagtrace doctor                                                  # this computer's DNS, proxy and route setup
```

In an interactive terminal the waterfall fills in live as each phase completes, then settles into the final report. Pipes, files, `--quiet`, `TERM=dumb` and `--format json` get plain, script-friendly output; `NO_COLOR` keeps the live view without color.

Try every finding locally with the [diagnostic lab](examples/lab/README.md): slow first byte, slow DNS, slow TLS, an expiring certificate, a wrong hostname, a broken IPv6 address, a redirect chain and a name that resolves differently in a container.

## Checking DNS

`lagtrace dns <name>` asks the DNS servers configured on this computer directly. It shows the records, their TTLs, any CNAME chain, how long the answer took and which server gave it. It tells "this name does not exist" apart from "the server failed" and "nothing answered", because only the first says anything about the name. If the first server fails, it tries the next and shows both.

Use `--type` for other records (A, AAAA, CNAME, MX, TXT, NS, SOA, PTR, SRV, CAA), `--reverse` to look up the name of an IP address, and `--resolver` to ask a specific server. The command exits 1 when no requested record is found.

`--compare-resolvers` asks 2 to 5 servers at once and shows the answers side by side. Different addresses alone are reported as information, because CDNs do that on purpose. A server that has no answer where another does is a warning, and the command exits 1 if any server failed.

The DNS queries skip the hosts file, search domains, per-domain VPN resolvers on macOS and split-DNS rules on Windows, while apps may use them. So for address lookups, lagtrace also runs this computer's normal lookup and warns if one side fails or the two share no address. On Linux, release builds do that lookup in Go: it reads the hosts file, but not other name services such as mDNS or LDAP.

## Checking a certificate

`lagtrace tls <host[:port]>` connects, completes a TLS handshake and stops there. It shows whether the certificate is trusted, the chain the server sent, when each certificate expires, and the negotiated TLS version, cipher and ALPN. A certificate that isn't trusted still has its whole chain printed, and the command exits 1, so it works as a check in scripts. If the server asks for a client certificate, the report says so and whether the connection was rejected. Revocation is not checked. The command connects directly and notes when a configured proxy was skipped.

## Comparing two runs

`lagtrace compare --baseline X --candidate Y` puts two `diagnose` runs side by side. Each side is a saved report from `diagnose --format json -o`, `-` for stdin, or a URL to measure now with the usual request flags (3 samples by default). It shows the median of each phase, then the facts that changed: the result, DNS answers, the address family, TLS, HTTP, redirects, and the computer's DNS servers, search domains, proxy variables and routes. A timing change counts only when the medians differ by at least 20 ms and 1.5 times and the samples don't overlap. Findings explain the likely cause, such as a different DNS server, and the command exits 1 when any of them is a warning or an error. See [comparing two runs](guide/compare.md) and the [container walkthrough](guide/container.md).

## Checking this computer

`lagtrace doctor` checks the setup that most often makes one computer behave differently from another, without sending any traffic: DNS servers, a local DNS service such as Docker's or systemd-resolved, search domains and `ndots`, the hosts file, proxy variables, IPv4 and IPv6 routes, and the certificate store. Each check is `ok`, `info`, `warn` or `fail`, and the command exits 1 when one fails. `--quiet` shows only warnings and failures.

## Reading the waterfall

Each phase is measured on one monotonic clock. A dash means that phase was unavailable or did not apply; it is never treated as zero. Phases may overlap, so their durations need not add to the total. The TCP row includes failed or staggered connection attempts. “Wait (first byte)” starts after the request is written and ends at the first response byte; it cannot identify the exact server-side cause. See [timing semantics](guide/timing.md) and [finding rules](guide/findings.md).

## Flags

`-X, --method` selects the method (`GET` by default). `-H, --header` repeats request headers; `-d, --data` and `--data-file` send a body and imply `POST` unless `-X` is set. Methods other than GET, HEAD and OPTIONS require `--allow-unsafe`. Use `$env:NAME` as a complete header value to read a secret from the environment.

Timing and repetition: `--timeout` (30s), `--connect-timeout` (10s), `--tls-timeout` (10s), `--dns-timeout` (5s), `--ttfb-timeout` (none), `--samples` (1, max 50), `--interval` (0), `--retries` (0, max 5), `--max-redirects` (10), `--max-body` (100MB).

Connection and TLS: `--ipv4`, `--ipv6`, `--resolver`, `--connect-to`, `--sni`, `--cacert`, `--cert`, `--key`, `--insecure`, `--http1.1`, `--http2`, `--proxy`, `--no-proxy`. Redirect and status policy: `--keep-auth-on-redirect`, `--expect-status`, `--redact-param` (repeatable).

Global output flags: `--format human|json`, `-o, --output`, `-v, --verbose`, `-q, --quiet`, `--no-color`. `LAGTRACE_*` environment variables mirror them. `NO_COLOR` disables color. Run `lagtrace diagnose --help` for complete flag descriptions.

`lagtrace dns` accepts `--type` (A,AAAA), `--reverse`, `--resolver`, `--compare-resolvers`, `--timeout` (5s) and the global output flags.

`lagtrace tls` accepts `--timeout` (10s), `--ipv4`, `--ipv6`, `--resolver`, `--connect-to`, `--sni`, `--cacert`, `--cert`, `--key`, `--insecure` and the global output flags.

`lagtrace compare` takes `--baseline` and `--candidate`, the `diagnose` request flags for live sides (`--samples` defaults to 3), and the global output flags. `lagtrace doctor` takes only the global output flags.

## JSON and exit codes

`lagtrace diagnose --format json <url>` writes one schema v1 document. It includes the method, per-sample hops, phase observations in integer nanoseconds, aggregates, and findings with evidence IDs. The [schema](api/schema/v1.json) is the machine contract; see the [field reference](guide/json-schema.md). `lagtrace dns`, `tls`, `compare` and `doctor` have their own schemas ([dns](api/schema/dns-v1.json), [tls](api/schema/tls-v1.json), [compare](api/schema/compare-v1.json), [doctor](api/schema/doctor-v1.json)), marked with `"kind"`. Diagnose reports also record the computer's DNS, proxy and route setup in `run.environment`. `-o report.json` writes with mode `0600` on Unix.

Exit codes: `0` success, `1` diagnostic failure, status expectation mismatch, a `compare` warning or a failed `doctor` check, `2` invalid input, `3` internal error, `130` interruption. A non-2xx HTTP status alone is evidence and does not cause exit 1. A partial report is emitted on diagnostic failure and interruption.

## More

See [local lab](examples/lab/README.md), [security policy](SECURITY.md), [contribution guide](CONTRIBUTING.md), and [changelog](CHANGELOG.md).
