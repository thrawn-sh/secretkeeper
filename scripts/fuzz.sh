#!/bin/sh
# Runs every fuzz target for FUZZ_TIME (default 10s), for mise run fuzz and CI.
#
#   scripts/fuzz.sh   (from the module root)
#
# A failing input is written to testdata/fuzz in its package: commit it with
# the fix.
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
