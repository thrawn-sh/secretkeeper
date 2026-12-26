#!/bin/sh
# Builds localhost/secretkeeper:TAG reproducibly from a Git revision and
# prints the image name and ID.
#
#   deploy/build-image.sh [REVISION] [TAG]   (defaults: HEAD, dev)
#
# - The context is `git archive REVISION`: only committed files.
# - --timestamp: all times are SOURCE_DATE_EPOCH (default 0); the commit
#   time would reveal when work was done.
# - --identity-label=false: no io.buildah.version label.
# - --no-cache: nothing from earlier builds.
set -eu
cd "$(dirname "$0")/.."
revision=${1:-HEAD}
tag=${2:-dev}
epoch=${SOURCE_DATE_EPOCH:-0}

if [ "$revision" = HEAD ] && [ -n "$(git status --porcelain)" ]; then
  echo "build-image: uncommitted changes are not included (building HEAD)" >&2
fi

build_context=$(mktemp -d)
trap 'rm -rf "$build_context"' EXIT
git archive "$revision" | tar -x -C "$build_context"

image=localhost/secretkeeper:$tag
podman build -q --no-cache --timestamp "$epoch" --identity-label=false \
  -t "$image" -f "$build_context/Containerfile" "$build_context" >/dev/null
echo "$image $(podman image inspect -f '{{.Id}}' "$image")"
