#!/bin/sh
# Builds the container image reproducibly from a Git revision:
# localhost/secretkeeper:TAG. Prints the image name and ID.
#
#   deploy/build-image.sh [REVISION] [TAG]   (defaults: HEAD, dev)
#
# - The build context is `git archive REVISION`, extracted to a temporary
#   directory: only committed files end up in the image, never local ones
#   (untracked or ignored files, build output).
# - --timestamp: image creation time, build history and the times of all
#   files in new layers are set to SOURCE_DATE_EPOCH (default 0), so the
#   same revision gives the same image ID and the image does not record
#   when it was built. The commit time is deliberately not used: it would
#   reveal when work was done.
# - --identity-label=false: no io.buildah.version label (build tool version).
# - --no-cache: nothing from earlier builds is reused.
#
# The same revision gives the same image ID as long as the pinned base
# image is the same. deploy/check-reproducible.sh verifies this.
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
