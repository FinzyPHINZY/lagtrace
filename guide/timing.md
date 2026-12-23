# Timing semantics

lagtrace measures each phase on one monotonic clock. JSON durations and offsets are integer nanoseconds; human output rounds to milliseconds, or microseconds below 1 ms. An unavailable phase has a `null` duration and an `unavailable_reason`.

| Phase | Starts | Ends |
|---|---|---|
| `dns` | First query sent | First usable address family returned |
| `tcp_connect` | First connection attempt | Winning connection established; includes stagger and failed attempts |
| `proxy_connect` | CONNECT request | Successful CONNECT response |
| `tls` | TLS handshake begins | Handshake and certificate verification complete |
| `request_write` | Request write begins | Request fully written |
| `ttfb_wait` | Request fully written | First response byte, including any interim 1xx response |
| `body_download` | Response body consumption starts | EOF, byte cap, or error |
| `total` | Hop starts | Hop ends |

Phases can overlap. Their durations should not be added to estimate total time. DNS queries for the other address family may continue after dialing starts. A reused connection has unavailable DNS, TCP, and TLS phases for that hop.

The system's trusted certificates are loaded before the hop starts, so they are not part of any phase. The `tls` phase does include the cryptographic work on both sides, which depends on the key exchange. Binaries built with Go 1.27 prefer P-384, which takes a few milliseconds longer than the X25519 exchange many other clients prefer.

## curl comparison

The local comparison harness maps curl's values as follows:

| lagtrace | curl |
|---|---|
| `tcp_connect` | `time_connect - time_namelookup` |
| `tls` | `time_appconnect - time_connect` |
| `request_write + ttfb_wait` | `time_starttransfer - time_pretransfer` |
| `total` | `time_total` |

The harness uses `curl --resolve` and lagtrace `--connect-to` so both skip DNS and reach the same local fixture. It compares medians of five cold processes, except for the 5 MB body, where single runs vary too much and it compares the fastest of fifteen. The ordinary tolerance is the larger of 5 ms or 10%. For the short TLS and total phases, it allows the larger of 10 ms or 20%; for HTTP/2 request plus first byte and a 5 MB body total, it allows the larger of 15 ms or 20%. The two HTTP/2 implementations schedule stream setup differently, and local body reading and buffering differ enough to exceed the tighter tolerance. On very short TLS requests, process scheduling, key exchange choice and curl's trust bundle loading can exceed 5 ms. These wider bounds apply only to those fixtures. curl may count request write differently, especially on HTTP/2, and its reported connection timing includes failed attempts as lagtrace's `tcp_connect` does.

## `lagtrace dns` and `lagtrace tls`

In `lagtrace dns`, each query is timed from sending the question to receiving the answer. When a UDP answer is truncated, the time includes the TCP retry. A lookup's time is the sum of its queries, including any to servers that failed first. Record types are asked in parallel, so the times don't add up to the command's duration. The system lookup is timed separately and runs alongside the DNS queries.

A loopback DNS server is usually a cache on this computer, such as systemd-resolved at `127.0.0.53`. Its answers can be very fast, and its TTLs show how long the cached copy has left, not the TTL the zone publishes.

`lagtrace tls` has the same DNS, TCP connect and TLS phases as `diagnose`. Its total ends when the handshake ends. When the server asks for a client certificate, lagtrace then waits up to 250 ms for a rejection, and that wait is not counted.
