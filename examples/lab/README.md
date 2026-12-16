# Local diagnostic lab

The lab uses one static Go binary in a scratch container. It publishes only localhost ports and needs no public network access. From the repository root on Linux:

```sh
mkdir -p examples/lab/bin
CGO_ENABLED=0 go build -o examples/lab/bin/lab ./examples/lab/server
docker compose -f examples/lab/docker-compose.yml up -d --build --pull never
```

Stop it with `docker compose -f examples/lab/docker-compose.yml down`.

| Scenario | Command | Expected finding |
|---|---|---|
| Slow first byte, HTTPS HTTP/2 (1.2 s) | `lagtrace diagnose --insecure https://127.0.0.1:18081/` | `ttfb.dominant` |
| Slow DNS (400 ms) | `lagtrace diagnose --resolver 127.0.0.1:15353 --ipv4 http://slow.lab:18082/` | `dns.slow` |
| Slow TLS handshake (500 ms) | `lagtrace diagnose --insecure https://127.0.0.1:18083/` | `tls.slow_vs_rtt` |
| Certificate expires in five days | `lagtrace diagnose --insecure https://127.0.0.1:18084/` | `tls.expiring` |
| Wrong certificate host | `lagtrace diagnose https://127.0.0.1:18085/` | `tls.verify_failed` |
| Broken IPv6 address, working IPv4 | `lagtrace diagnose --resolver 127.0.0.1:15353 http://broken.lab:18086/` | `ip.family_fallback` |
| Three redirects, including another origin | `lagtrace diagnose http://127.0.0.1:18087/` | `redirect.overhead` |

Use `--format json` to inspect the exact `rule_id` and evidence IDs. The HTTPS fixtures create their own certificates at startup. `--insecure` is used only where the scenario needs to proceed past the local untrusted certificate; the wrong-host scenario keeps verification enabled. The DNS fixture is implemented in the lab binary, with records mirrored in `dns/Corefile`, so the lab does not pull a CoreDNS image.
