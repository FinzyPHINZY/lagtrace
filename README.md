# lagtrace

Find out where the time goes when an API is slow.

`lagtrace diagnose <url>` measures DNS, TCP, proxy CONNECT, TLS, request write, first byte, body download and total time. It records connection attempts and redirects, then links each finding to the measurements that support it. It runs locally, without an account or telemetry.

## Install

Install channels below become available after the first tagged release. Until then, use `go build -o lagtrace ./cmd/lagtrace` from this repository.

### Linux

```sh
brew install FinzyPHINZY/tap/lagtrace
curl -fsSL https://raw.githubusercontent.com/FinzyPHINZY/lagtrace/main/install.sh | sh
sudo apt install ./lagtrace_*.deb       # downloaded .deb
sudo dnf install ./lagtrace-*.rpm       # downloaded .rpm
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

## First command

```sh
lagtrace diagnose https://api.example.com/orders
```

The following output was captured from the [local slow-first-byte lab](examples/lab/README.md). Values vary with the machine and run:

```text
$ lagtrace diagnose --insecure https://127.0.0.1:18081/
GET https://127.0.0.1:18081/ → 200 OK · HTTP/2.0 · 127.0.0.1:18081 (IPv4)
!! TLS verification disabled (--insecure)

  DNS lookup                —
  TCP connect          204 µs
  Proxy CONNECT             —
  TLS handshake         16 ms  TLS 1.3 · h2 · cert valid 364 days
  Request write         17 ms
  Wait (first byte)   1203 ms
  Body download         83 µs  2 bytes
  ─────────────────────────
  Total               1219 ms

Findings
  ● The --insecure option was enabled [warning · confidence: high]
  ● Waiting for first byte dominates (99% of total) [warning · confidence: high]
```

## Reading the waterfall

Each phase is measured on one monotonic clock. A dash means that phase was unavailable or did not apply; it is never treated as zero. Phases may overlap, so their durations need not add to the total. The TCP row includes failed or staggered connection attempts. “Wait (first byte)” starts after the request is written and ends at the first response byte; it cannot identify the exact server-side cause. See [timing semantics](docs/timing.md) and [finding rules](docs/findings.md).

## Common scenarios

| Scenario from the product brief | Release 1.0 coverage |
|---|---|
| Checkout slows after deployment | ✅ First-byte and setup timings with evidence-linked findings |
| Laptop works, container fails | ◐ Run in each environment and compare JSON manually; `compare` follows in 1.2 |
| Domain fails after DNS or certificate change | ◐ `diagnose` shows DNS and TLS evidence; standalone inspection follows in 1.1 |
| Benchmark before a backend release | 🔜 Planned beyond 1.0 |
| Monitor intermittent outages | 🔜 Planned beyond 1.0 |

## Flags

`-X, --method` selects the method (`GET` by default). `-H, --header` repeats request headers; `-d, --data` and `--data-file` send a body and imply `POST` unless `-X` is set. Methods other than GET, HEAD and OPTIONS require `--allow-unsafe`. Use `$env:NAME` as a complete header value to read a secret from the environment.

Timing and repetition: `--timeout` (30s), `--connect-timeout` (10s), `--tls-timeout` (10s), `--dns-timeout` (5s), `--ttfb-timeout` (none), `--samples` (1, max 50), `--interval` (0), `--retries` (0, max 5), `--max-redirects` (10), `--max-body` (100MB).

Connection and TLS: `--ipv4`, `--ipv6`, `--resolver`, `--connect-to`, `--sni`, `--cacert`, `--cert`, `--key`, `--insecure`, `--http1.1`, `--http2`, `--proxy`, `--no-proxy`. Redirect and status policy: `--keep-auth-on-redirect`, `--expect-status`, `--redact-param` (repeatable).

Global output flags: `--format human|json`, `-o, --output`, `-v, --verbose`, `-q, --quiet`, `--no-color`. `LAGTRACE_*` environment variables mirror them. `NO_COLOR` disables color. Run `lagtrace diagnose --help` for complete flag descriptions.

## JSON and exit codes

`lagtrace diagnose --format json <url>` writes one schema v1 document. It includes the method, per-sample hops, phase observations in integer nanoseconds, aggregates, and findings with evidence IDs. The [schema](api/schema/v1.json) is the machine contract; see the [field reference](docs/json-schema.md). `-o report.json` writes with mode `0600` on Unix.

Exit codes: `0` success, `1` diagnostic failure or status expectation mismatch, `2` invalid input, `3` internal error, `130` interruption. A non-2xx HTTP status alone is evidence and does not cause exit 1. A partial report is emitted on diagnostic failure and interruption.

## Roadmap

The [roadmap](docs/roadmap.md) starts with standalone DNS and TLS inspection (1.1), comparison and self-check (1.2), then additional protocol commands and configuration (1.3). Benchmarking and monitoring follow in later phases; they are not part of release 1.0.

See [local lab](examples/lab/README.md), [security policy](SECURITY.md), [contribution guide](CONTRIBUTING.md), and [changelog](CHANGELOG.md).
