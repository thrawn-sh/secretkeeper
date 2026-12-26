# Benchmarks
What secretkeeper costs, how that is measured, and the limits that CI checks.

```sh
$> mise run bench          # scripts/check-bench.sh: runs the benchmarks and checks the limits
```

## What is measured
| Benchmark | Package | Question |
|---|---|---|
| `BenchmarkOverhead` | `internal/proxy` | a small request to a local TLS server, directly and through the proxy, one after the other on one connection |
| `BenchmarkManyAgents` | `internal/proxy` | a small request and a stream of 200 events with 16 or 1000 agents configured, each with a secret of its own; clients run in parallel through the first 16 agents, so only the size of the configuration differs |
| `BenchmarkScale` | `internal/redact` | masking alone with 1 to 1000 secrets loaded: per stream event of 194 bytes and per body of 16 KiB. `alike`: the secrets begin like the keys of one vendor; `unlike`: every secret begins differently |
| `BenchmarkHeaderValue` | `internal/redact` | the checks on one response header, its name and its value |
| `BenchmarkHostile` | `internal/redact` | 16 KiB built to keep the scan busy with 1000 secrets loaded: bytes that begin like a secret over and over, without ever matching |

The secrets of the `internal/redact` benchmarks are the same in every run, so two runs measure the same.

## Limits
The limits are ratios between benchmarks of one run, so they hold on a fast and on a slow machine. The last one is a time, with a bound that is several times what a slow machine needs. Every benchmark runs three times and the best run counts.

| Comparison | Limit | Measured |
|---|---|---|
| stream event: 1000 secrets / 1 secret | 2.0 | 1.04 |
| body: 1000 secrets / 1 secret | 2.0 | 1.10 |
| stream event: 1000 unlike secrets / 1 secret | 2.0 | 1.06 |
| body: 1000 unlike secrets / 1 secret | 2.0 | 1.13 |
| header: 1000 secrets / 1 secret | 2.0 | 1.05 |
| hostile body (start that all secrets share) / plain body | 40 | 8.9 |
| hostile body (start of one secret) / plain body | 20 | 3.2 |
| hostile body (full bucket at every byte) / plain body | 300 | 98 |
| request: 1000 agents / 16 agents | 2.0 | 0.93 |
| stream of 200 events: 1000 agents / 16 agents | 2.0 | 1.01 |
| small request: through the proxy / direct | 4.0 | 2.44 |
| small request: through the proxy minus direct | 5 ms | 0.3 to 0.6 ms |

The first five and the two with agents say that the cost of a response does not grow with the number of loaded secrets: every response is scanned for every secret, in one pass. The hostile ones bound what a text can cost that is built to keep the scan busy. The last two bound what the proxy adds to a request: as a share of a request to a local server, and as time.

## Figures
25 December 2026, Intel Core i7-3930K (6 cores, 12 threads, from 2011), Linux, Go 1.27.5. Client, proxy and upstream ran on the same machine, so absolute numbers are on the slow side; the ratios are what matters. "Before" is the search pattern by pattern that the single pass replaced (commit `be78997`), run with the same benchmarks.

Masking alone:

| | Before | Now |
|---|---|---|
| stream event, 1 secret | 0.26 µs | 0.40 µs |
| stream event, 10 secrets | 2.4 µs | 0.42 µs |
| stream event, 100 secrets | 23 µs | 0.41 µs |
| stream event, 1000 secrets | 263 µs | 0.42 µs |
| stream event, 1000 unlike secrets | 329 µs | 0.43 µs |
| body, 1 secret | 542 MB/s | 555 MB/s |
| body, 10 secrets | 71 MB/s | 556 MB/s |
| body, 100 secrets | 7.4 MB/s | 553 MB/s |
| body, 1000 secrets | 0.74 MB/s | 505 MB/s |
| body, 1000 unlike secrets | 0.90 MB/s | 490 MB/s |
| header name and value, 1 secret | 0.76 µs | 0.17 µs |
| header name and value, 1000 secrets | 85 µs | 0.18 µs |
| hostile body, four bytes that all secrets begin with | 0.57 MB/s | 209 MB/s |
| hostile body, start that all secrets share, then the costliest byte | 0.54 MB/s | 57 MB/s |
| hostile body, start of one secret | 0.50 MB/s | 152 MB/s |
| hostile body, a secret without its last byte | 0.62 MB/s | 473 MB/s |
| hostile body, a full bucket at every byte | 2.8 MB/s | 5.0 MB/s |

The last row is the worst text for the worst configuration: sixteen secrets that begin with the same byte four times and have nothing else in common, and a text of nothing but this byte. Every byte of it is then compared with sixteen patterns. Secrets as vendors issue them do not do this; the two rows above it are what such secrets allow. A stream of this text keeps one core busy, and an agent can hold `max_concurrent_requests` of them.

Through the proxy (12 clients in parallel; the time includes client and upstream):

| | Before | Now |
|---|---|---|
| request, 16 agents | 67 µs | 62 µs |
| request, 1000 agents | 176 µs | 57 µs |
| stream of 200 events, 16 agents | 0.81 ms | 0.73 ms |
| stream of 200 events, 1000 agents | 9.6 ms | 0.74 ms |

One request after the other on one connection (`BenchmarkOverhead`, one secret): 0.2 to 0.5 ms directly and 0.5 to 1.1 ms through the proxy, depending on what else the machine does; the ratio stays between 2 and 2.5. The single pass does not change this; with one secret the scan was never what a request cost.

## Acceptance limits
The limits the proxy has to keep, with the results at hand. The first and the last come from the benchmarks above, and CI checks both: the first as a time (and as a ratio to the direct request), the last as a ratio. The others were measured once with the real binary, a load client and a TLS stub on the same machine (25 December 2026, before the single pass, one secret loaded) and are not automated.

| Limit | Result |
|---|---|
| A small request takes at most 5 ms longer through the proxy than directly (same host, upstream connection open) | 0.3 to 0.6 ms |
| A stream event arrives at most 5 ms later than directly | within 1 ms up to 200 concurrent streams |
| A large binary response reaches at least 90 % of the direct throughput (binary types are not scanned) | 90 % (287 of 319 MB/s) |
| Less than 50 MB of memory with 20 concurrent streams | 22 MiB (45 MiB with 200, 145 MiB with 1000) |
| The cost of a response does not grow with the number of loaded secrets (at most twice from 1 to 1000) | 1.04 to 1.13 times |

An earlier limit, "500 requests in a row at most 10 % slower than direct", is dropped: against a local server that answers in half a millisecond every proxy doubles the time. The first limit takes its place.
