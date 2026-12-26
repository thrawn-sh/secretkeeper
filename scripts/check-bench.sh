#!/bin/sh
# Runs the benchmarks and checks them against limits. Used locally
# (mise run bench) and in CI.
#
#   scripts/check-bench.sh   (run from the module root)
#
# The limits are ratios between benchmarks of the same run, so they hold on
# a fast and on a slow machine: what a thousand secrets cost compared with
# one, what a request through the proxy costs compared with a direct one.
# One limit is a time: a small request may take at most 5 ms longer through
# the proxy than directly, which is several times what a slow machine needs.
# Every benchmark runs BENCH_COUNT times (default 3) for BENCH_TIME each
# (default 0.5s); the best run counts, which keeps a busy machine from
# failing the check. bench/README.md explains the benchmarks and has the
# figures of a full run.
set -eu
[ -f go.mod ] || { echo "check-bench: run from the module root" >&2; exit 1; }

results="$(mktemp)"
trap 'rm -f "${results}"' EXIT

run() {
    "${GO:-go}" test -run '^$' -bench "$1" -benchtime "${BENCH_TIME:-0.5s}" -count "${BENCH_COUNT:-3}" "$2" | tee -a "${results}"
}
run 'Scale|Hostile|HeaderValue' ./internal/redact/
run 'Overhead|ManyAgents' ./internal/proxy/

awk '
# "BenchmarkScale/secrets=1/alike/event-12   3121644   406.6 ns/op ..."
/^Benchmark/ && $4 == "ns/op" {
    name = $1
    sub(/-[0-9]+$/, "", name)
    if (!(name in best) || $3 < best[name]) {
        best[name] = $3
    }
}

# check(what, numerator, denominator, limit): the ratio must not exceed the limit.
function check(what, numerator, denominator, limit,    ratio) {
    if (!(numerator in best) || !(denominator in best)) {
        printf "FAIL  %-58s benchmark missing\n", what
        failed = 1
        return
    }
    ratio = best[numerator] / best[denominator]
    printf "%-5s %-58s %6.2f  (limit %.1f)\n", (ratio > limit ? "FAIL" : "ok"), what, ratio, limit
    if (ratio > limit) {
        failed = 1
    }
}

# added(what, slower, faster, limit): slower may take at most limit
# milliseconds longer than faster.
function added(what, slower, faster, limit,    difference) {
    if (!(slower in best) || !(faster in best)) {
        printf "FAIL  %-58s benchmark missing\n", what
        failed = 1
        return
    }
    difference = (best[slower] - best[faster]) / 1000000
    printf "%-5s %-58s %6.2f  (limit %.1f)\n", (difference > limit ? "FAIL" : "ok"), what, difference, limit
    if (difference > limit) {
        failed = 1
    }
}

END {
    print ""
    print "Ratios, best of the runs:"
    check("stream event: 1000 secrets / 1 secret", "BenchmarkScale/secrets=1000/alike/event", "BenchmarkScale/secrets=1/alike/event", 2.0)
    check("body: 1000 secrets / 1 secret", "BenchmarkScale/secrets=1000/alike/body16K", "BenchmarkScale/secrets=1/alike/body16K", 2.0)
    check("stream event: 1000 unlike secrets / 1 secret", "BenchmarkScale/secrets=1000/unlike/event", "BenchmarkScale/secrets=1/alike/event", 2.0)
    check("body: 1000 unlike secrets / 1 secret", "BenchmarkScale/secrets=1000/unlike/body16K", "BenchmarkScale/secrets=1/alike/body16K", 2.0)
    check("header: 1000 secrets / 1 secret", "BenchmarkHeaderValue/secrets=1000", "BenchmarkHeaderValue/secrets=1", 2.0)
    check("hostile body (common start) / plain body", "BenchmarkHostile/common", "BenchmarkScale/secrets=1000/alike/body16K", 40.0)
    check("hostile body (start of one secret) / plain body", "BenchmarkHostile/alone", "BenchmarkScale/secrets=1000/unlike/body16K", 20.0)
    check("hostile body (full bucket at every byte) / plain body", "BenchmarkHostile/bucket", "BenchmarkScale/secrets=1000/unlike/body16K", 300.0)
    check("request: 1000 agents / 16 agents", "BenchmarkManyAgents/agents=1000/x", "BenchmarkManyAgents/agents=16/x", 2.0)
    check("stream: 1000 agents / 16 agents", "BenchmarkManyAgents/agents=1000/stream", "BenchmarkManyAgents/agents=16/stream", 2.0)
    check("small request: through the proxy / direct", "BenchmarkOverhead/proxy", "BenchmarkOverhead/direct", 4.0)
    print ""
    print "Added time in milliseconds, best of the runs:"
    added("small request: through the proxy - direct", "BenchmarkOverhead/proxy", "BenchmarkOverhead/direct", 5.0)
    exit failed
}
' "${results}"
