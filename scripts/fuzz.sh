#!/bin/sh
# Runs every fuzz target for a short time. Used locally (mise run fuzz) and
# in CI.
#
#   scripts/fuzz.sh   (run from the module root)
#
# The seeds of every target run with the tests anyway; this tries new inputs
# on every run, FUZZ_TIME per target (default 10s). An input that fails is
# printed and written to testdata/fuzz in its package: commit it with the
# fix, the tests then repeat it.
set -eu
[ -f go.mod ] || { echo "fuzz: run from the module root" >&2; exit 1; }

go="${GO:-go}"
found=0
for package in $("${go}" list ./...); do
    for target in $("${go}" test -list '^Fuzz' "${package}" | grep '^Fuzz' || true); do
        found=$((found + 1))
        echo "== ${package} ${target}"
        "${go}" test -run '^$' -fuzz "^${target}\$" -fuzztime "${FUZZ_TIME:-10s}" -fuzzminimizetime 5s "${package}"
    done
done
[ "${found}" -gt 0 ] || { echo "fuzz: no fuzz targets found" >&2; exit 1; }
echo "fuzz: ${found} targets ran without a finding"
