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
| Slow first byte, HTTPS HTTP/2 (1.2 s) | `lagtrace diagnose --cacert examples/lab/bin/ca.pem https://127.0.0.1:18081/` | `ttfb.dominant` |
| Slow DNS (400 ms) | `lagtrace diagnose --resolver 127.0.0.1:15353 --ipv4 http://slow.lab:18082/` | `dns.slow` |
| Slow TLS handshake (500 ms) | `lagtrace diagnose --cacert examples/lab/bin/ca.pem https://127.0.0.1:18083/` | `tls.slow_vs_rtt` |
| Certificate expires in five days | `lagtrace diagnose --cacert examples/lab/bin/ca.pem https://127.0.0.1:18084/` | `tls.expiring` |
| Wrong certificate host | `lagtrace diagnose --cacert examples/lab/bin/ca.pem https://127.0.0.1:18085/` | `tls.verify_failed` |
| Broken IPv6 address, working IPv4 | `lagtrace diagnose --resolver 127.0.0.1:15353 http://broken.lab:18086/` | `ip.family_fallback` |
| Three redirects, including another origin | `lagtrace diagnose http://127.0.0.1:18087/` | `redirect.overhead` |
| Certificate check only, expiring | `lagtrace tls --cacert examples/lab/bin/ca.pem 127.0.0.1:18084` | `tls.expiring` |
| Name that does not exist | `lagtrace dns --resolver 127.0.0.1:15353 missing.lab` | `dns.name_not_found` |
| DNS server failure | `lagtrace dns --resolver 127.0.0.1:15353 servfail.lab` | `dns.server_failure` |
| DNS server that never answers | `lagtrace dns --resolver 127.0.0.1:15353 --timeout 1s silent.lab` | `dns.no_response` |
| CNAME records that point at each other | `lagtrace dns --resolver 127.0.0.1:15353 loop.lab` | `dns.cname_loop` |
| Slow DNS answer, DNS only | `lagtrace dns --resolver 127.0.0.1:15353 --type A slow.lab` | `dns.slow` |
| Name without the requested record type | `lagtrace dns --resolver 127.0.0.1:15353 --type MX broken.lab` | `dns.no_records` |
| Certificate check only, wrong host | `lagtrace tls --cacert examples/lab/bin/ca.pem 127.0.0.1:18085` | `tls.verify_failed` |
| Name that resolves differently in a container | See [below](#container-dns) | `compare.dns_differs` |

Use `--format json` to inspect the exact `rule_id` and evidence IDs. At startup the lab creates one throwaway CA, signs every HTTPS fixture certificate with it, and writes the CA certificate to `examples/lab/bin/ca.pem`. Pass it with `--cacert` so certificates are fully verified and no `--insecure` is needed; the wrong-host scenario still fails verification because its certificate names a different host. The CA changes on every restart. The DNS fixture is implemented in the lab binary, with records mirrored in `dns/Corefile`, so the lab does not pull a CoreDNS image.

## Container DNS

The lab container is also reachable as `split.lab` through Docker's embedded DNS, while the lab DNS server answers `127.0.0.1` for the same name. Measure from the host, then compare from a client container on the lab network:

```sh
CGO_ENABLED=0 go build -o examples/lab/bin/lagtrace ./cmd/lagtrace
examples/lab/bin/lagtrace diagnose --resolver 127.0.0.1:15353 --samples 3 --format json -o examples/lab/bin/host.json http://split.lab:18082/
docker compose -f examples/lab/docker-compose.yml --profile client build client
docker compose -f examples/lab/docker-compose.yml --profile client run --rm client \
  compare --baseline /out/host.json --candidate http://split.lab:18082/
```

The comparison exits 1 with `compare.dns_differs` and `compare.environment_differs`: the container used Docker's DNS server at `127.0.0.11`, with a different `ndots`, and got the lab container's own address. See [works on my laptop, fails in a container](../../guide/container.md).
