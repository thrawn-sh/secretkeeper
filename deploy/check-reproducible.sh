#!/bin/sh
# Verifies that the working tree builds reproducibly: the binary (in two
# directories and in the image's build stage) and the image (twice without
# cache) must be identical.
#
#   mise exec -- deploy/check-reproducible.sh
set -eu
cd "$(dirname "$0")/.."
# The real go binary: a version-manager shim may not work in temporary directories.
GO="$(go env GOROOT)/bin/go"
export GO
work_directory=$(mktemp -d)
build_stage_image=localhost/secretkeeper-reproducibility-check
cleanup() {
  rm -rf "$work_directory"
  podman rmi -f "$build_stage_image" localhost/secretkeeper:reproducibility-1 localhost/secretkeeper:reproducibility-2 >/dev/null 2>&1 || true
}
trap cleanup EXIT

# The working tree as a git tree object, via a temporary index.
tree=$(GIT_INDEX_FILE="$work_directory/index" sh -c 'git read-tree HEAD && git add -A && git write-tree')

build_in() { # build_in DIRECTORY OUTPUT
  mkdir -p "$1"
  git archive "$tree" | tar -x -C "$1"
  (cd "$1" && sh scripts/build-binary.sh "$2")
}
build_in "$work_directory/a" "$work_directory/local-1"
build_in "$work_directory/some/other/path" "$work_directory/local-2"

git archive "$tree" | podman build -q --target build -t "$build_stage_image" -f Containerfile - >/dev/null
container=$(podman create "$build_stage_image")
podman cp "$container:/out/secretkeeper" "$work_directory/container"
podman rm "$container" >/dev/null

(
  cd "$work_directory"
  sha256sum local-1 local-2 container
  [ "$(sha256sum < local-1)" = "$(sha256sum < local-2)" ] && [ "$(sha256sum < local-1)" = "$(sha256sum < container)" ] || {
    echo "check-reproducible: binaries differ" >&2
    exit 1
  }
)
echo "check-reproducible: binaries identical ($("$GO" version | cut -d' ' -f3), $("$GO" env GOOS)/$("$GO" env GOARCH))"

first=$(deploy/build-image.sh "$tree" reproducibility-1 | cut -d' ' -f2)
second=$(deploy/build-image.sh "$tree" reproducibility-2 | cut -d' ' -f2)
echo "image ID: $first"
if [ "$first" != "$second" ]; then
  echo "check-reproducible: image IDs differ, second build: $second" >&2
  exit 1
fi
echo "check-reproducible: images identical"
