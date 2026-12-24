# Changelog

All notable changes to lagtrace are documented here, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.2.0] - 2026-12-24

### Added

- `lagtrace dns <name>` asks this computer's configured DNS servers directly and shows the records, TTLs, CNAME chain, timing and which server answered. It supports A, AAAA, CNAME, MX, TXT, NS, SOA, PTR, SRV and CAA, `--reverse` for IP addresses and `--resolver` for a specific server. JSON output follows the new `api/schema/dns-v1.json`.
- `lagtrace dns --compare-resolvers` asks 2 to 5 DNS servers in parallel and points out where their answers differ.
- `lagtrace dns` also runs this computer's normal address lookup, and warns when it disagrees with the DNS server.
- The local lab has DNS failure scenarios for `lagtrace dns`.
- `lagtrace tls <host[:port]>` checks a server's certificate and TLS settings without sending an HTTP request: trust, the chain the server sent, expiry, TLS version, cipher and ALPN. It exits 1 when the certificate is not trusted, and reports when a server asks for a client certificate. JSON output follows the new `api/schema/tls-v1.json`.

### Fixed

- A TCP connect that timed out could be reported as a generic connection failure on a busy computer, because the dialer can report its deadline just before the context does.
- HTTP/2 responses that arrived almost instantly could be reported without a request write phase, and the live view could show its phases out of order.

## [1.1.2] - 2026-12-18

### Fixed

- The TLS phase and the totals no longer include the time lagtrace spends loading the system's trusted certificates. On Linux this added about 10 ms to the first HTTPS connection of a run.

## [1.1.1] - 2026-12-18

### Fixed

- On HTTP/2, request write no longer includes the time spent on DNS, TCP and TLS.
- Runs that get no response no longer report HTTP status 0 or a "HTTP response status was 0" finding. In JSON, `http` is `null` for those hops.
- With `--expect-status`, a run that gets no response keeps its real error instead of reporting a status mismatch.

## [1.1.0] - 2026-12-17

### Added

- Live waterfall in interactive terminals: each phase fills in as it happens, with a spinner and elapsed time, then settles into the final report. Ctrl+C cancels the run, prints the partial report and exits with code 130.
- Styled final report for interactive terminals, with phase colors, a slowest-phase marker and a findings box. `NO_COLOR` and `--no-color` keep the layout without color.
- Performance measurements in `guide/performance.md`.
- Manual install guide in `guides/manual-install.md`.

### Changed

- Pipes, files (`-o`), `--quiet`, `TERM=dumb` and `--format json` keep the plain output unchanged.
- The local lab signs its HTTPS certificates with one throwaway CA and writes it to `examples/lab/bin/ca.pem`, so lab scenarios run with `--cacert` instead of `--insecure`.

### Fixed

- On Windows, very fast requests no longer report request write, first-byte wait or body download as not reached.

## [1.0.0] - 2026-12-16

### Added

- `diagnose` with HTTP/1.1 and HTTP/2 timing, redirects, retries and repeated samples.
- Evidence-linked findings, human waterfall and JSON report schema v1.
- `version` and `completion` commands.
- Local integration lab.
- Installation through Homebrew, Scoop, `.deb` and `.rpm` packages, `install.sh`, `install.ps1`, `go install` and GitHub Releases archives with checksums, signatures and SBOMs.

[Unreleased]: https://github.com/FinzyPHINZY/lagtrace/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/FinzyPHINZY/lagtrace/compare/v1.1.2...v1.2.0
[1.1.2]: https://github.com/FinzyPHINZY/lagtrace/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/FinzyPHINZY/lagtrace/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/FinzyPHINZY/lagtrace/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/FinzyPHINZY/lagtrace/releases/tag/v1.0.0
