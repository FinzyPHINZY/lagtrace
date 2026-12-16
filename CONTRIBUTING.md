# Contributing

Build and test with a supported Go toolchain:

```sh
make build
make lint
make test
make integration
```

Tests use local HTTP, DNS, TLS and proxy fixtures. They must never access the public internet. Docker and curl tests use the `integration` build tag; the ordinary suite runs without Docker. Keep report schema and golden fixtures in sync when changing output. Run race tests and `go vet` before proposing a change.

Keep code changes focused. Include a regression test for a bug fix and explain timing or availability changes in the relevant documentation. Do not add network dependencies to the normal test path.
