#!/bin/sh
# Builds the secretkeeper binary reproducibly, for mise run build and CI.
#
#   scripts/build-binary.sh [OUTPUT]   (from the module root; default ./secretkeeper)
#
# - -trimpath: no paths of the build machine
# - -buildvcs=false: no commit, commit time or "modified" flag
# - GOTOOLCHAIN=local: never a downloaded toolchain
# - GOFLAGS, GOAMD64, GOEXPERIMENT fixed; modules verified against go.sum
# - CGO_ENABLED=0: static binary
# - VERSION (optional) is embedded as main.version
set -eu
[ -f go.mod ] || { echo "build-binary: run from the module root" >&2; exit 1; }
export CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOAMD64=v1 GOEXPERIMENT=
exec "${GO:-go}" build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.version=${VERSION:-dev}" \
    -o "${1:-secretkeeper}" ./cmd/secretkeeper
