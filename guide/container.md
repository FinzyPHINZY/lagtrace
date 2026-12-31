# Works on my laptop, fails in a container

A request that works on your computer can fail or behave differently inside a container. The usual causes are DNS (a different server, search domains, `ndots`, a hosts file entry that only exists on one side), proxy variables, a missing IPv6 route, or a missing certificate store. `lagtrace compare` shows which of these differ, next to the timing and the result.

## 1. Measure on your computer

```sh
lagtrace diagnose --samples 3 --format json -o laptop.json https://api.example.com/health
```

## 2. Measure in the container and compare

Copy the lagtrace binary and `laptop.json` into the container, or mount them, then run:

```sh
lagtrace compare --baseline laptop.json --candidate https://api.example.com/health
```

The candidate is measured inside the container, with the container's own DNS, proxy and certificate settings. To compare later, save a report in the container too and compare the two files anywhere:

```sh
lagtrace diagnose --samples 3 --format json -o container.json https://api.example.com/health
lagtrace compare --baseline laptop.json --candidate container.json
```

With Docker you can mount both from the current folder:

```sh
docker run --rm -v "$PWD:/work" -w /work your-image \
  ./lagtrace compare --baseline laptop.json --candidate https://api.example.com/health
```

## 3. Check each machine

`lagtrace doctor` checks one machine's setup without sending any traffic. Run it on both sides:

```sh
lagtrace doctor
```

It reports the DNS servers, a local DNS service such as Docker's embedded DNS (`127.0.0.11`) or systemd-resolved (`127.0.0.53`), search domains and `ndots`, the hosts file, proxy variables, IPv4 and IPv6 routes, and whether the certificate store loads. It exits 1 when a check fails.

## Reading the result

- `compare.outcome_differs`: only one side worked. Start with the phase where the other one stopped.
- `compare.dns_differs`: the two sides got different addresses. If the DNS servers, search domains or hosts entries also differ, that is the likely reason.
- `compare.environment_differs` alone: the setups differ, but the request behaved the same.
- `compare.phase_slower` on the wait for the first byte, with DNS, TCP and TLS unchanged: the server took longer, not the network.

## Try it in the lab

The [local lab](../examples/lab/README.md) reproduces this. The lab container is also reachable as `split.lab` through Docker's embedded DNS, while the lab DNS server answers `127.0.0.1` for the same name. From the repository root on Linux, with the lab running:

```sh
CGO_ENABLED=0 go build -o examples/lab/bin/lagtrace ./cmd/lagtrace
examples/lab/bin/lagtrace diagnose --resolver 127.0.0.1:15353 --samples 3 --format json -o examples/lab/bin/host.json http://split.lab:18082/
docker compose -f examples/lab/docker-compose.yml --profile client build client
docker compose -f examples/lab/docker-compose.yml --profile client run --rm client \
  compare --baseline /out/host.json --candidate http://split.lab:18082/
```

The comparison exits 1 with `compare.dns_differs`, because the container resolved `split.lab` to the lab container's address through `127.0.0.11`, and `compare.environment_differs` for the different DNS servers and `ndots`.
