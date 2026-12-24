#!/bin/sh
# Builds the secretkeeper binary reproducibly. Used for local builds
# (mise run build) and in CI, so both use the same settings.
#
#   scripts/build-binary.sh [OUTPUT]   (run from the module root;
#                                       default output: ./secretkeeper)
#
# The same source with the same Go version (go.mod) and target (GOOS,
# GOARCH) gives a bit-identical binary, independent of the build directory,
# the machine and the time.
#
# - -trimpath: no paths of the build machine in the binary
# - -buildvcs=false: no commit, commit time or "modified" flag; otherwise a
#   build in a git checkout would differ from one without .git
# - GOTOOLCHAIN=local: never switch to a downloaded toolchain silently
# - GOFLAGS, GOAMD64, GOEXPERIMENT fixed, so the environment cannot change
#   the result; modules are verified against go.sum (-mod=readonly)
# - CGO_ENABLED=0: static binary, no C toolchain involved
# - VERSION (optional) is embedded as main.version
set -eu
[ -f go.mod ] || { echo "build-binary: run from the module root" >&2; exit 1; }
export CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOAMD64=v1 GOEXPERIMENT=
exec "${GO:-go}" build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.version=${VERSION:-dev}" \
    -o "${1:-secretkeeper}" ./cmd/secretkeeper
