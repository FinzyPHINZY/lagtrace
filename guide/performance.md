# Performance

lagtrace should add almost nothing to what it measures. The release 1 targets are a `diagnose` startup under 100 ms and peak memory under 64 MiB.

## Results

Measured on 2026-12-17 from commit `ed230b0`. Each case ran 50 times with output piped, so no live view was involved. Wall time is the whole process, from exec to exit, including the network work against loopback.

| Command | Median wall time | p95 wall time | Peak RSS |
| --- | --- | --- | --- |
| `lagtrace version` | 5.2 ms | 8.3 ms | 7.8 MiB |
| `lagtrace diagnose --format json http://127.0.0.1:1/` (connection refused) | 8.3 ms | 10.2 ms | 9.4 MiB |
| `lagtrace diagnose --format json http://127.0.0.1:<port>/` (local HTTP 200) | 9.3 ms | 10.9 ms | 10.0 MiB |
| `lagtrace diagnose --format json --insecure https://127.0.0.1:<port>/` (local HTTPS 200) | 21.5 ms | 25.1 ms | 13.9 MiB |

The HTTPS case was measured on 2026-12-18 for 1.1.2. About 10 ms of it is loading the system's trusted certificates, which happens before any phase is timed.

Reference machine: Intel Core i7-8650U (4 cores, 8 threads, 1.90 GHz), 16 GB RAM, Linux 6.8, Go 1.23.4, `make build`.

## Reproduce

Build with `make build`, start any local HTTP server, then time repeated runs and read peak RSS with GNU `time`:

```sh
for i in $(seq 50); do /usr/bin/time -f '%e s %M KB' ./dist/lagtrace diagnose --format json http://127.0.0.1:8000/ > /dev/null; done
```

Results against remote targets are dominated by network time, which is what lagtrace reports; they say little about lagtrace's own overhead.

## Interactive terminals

When output goes to an interactive terminal, the terminal UI library asks the terminal for its background color once at startup. Terminals answer in a few milliseconds. A terminal that never answers can delay startup by up to 5 seconds. Pipes, files, `TERM=dumb`, screen and tmux skip the query.
