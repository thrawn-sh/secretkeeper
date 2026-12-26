#!/bin/sh
# Checks images for personal data: .git files and identifying strings (Git
# user name and e-mail, home directory, login and host name) in the files,
# metadata and build history.
#
#   deploy/check-artifacts.sh [IMAGE...]   (default: localhost/secretkeeper:dev)
#
# CHECK_PATTERNS names a file with extra search strings, one per line.
# Exit status 1 if anything was found.
set -eu
cd "$(dirname "$0")/.."
if [ $# -eq 0 ]; then
  set -- localhost/secretkeeper:dev
fi

work_directory=$(mktemp -d)
container=""
cleanup() {
  if [ -n "$container" ]; then podman rm -f "$container" >/dev/null 2>&1 || true; fi
  rm -rf "$work_directory"
}
trap cleanup EXIT INT TERM

# Only strings of at least 4 characters: shorter ones match everywhere.
patterns="$work_directory/patterns"
{
  git config user.name || true
  git config user.email || true
  echo "${HOME:-}"
  id -un 2>/dev/null || true
  hostname 2>/dev/null || true
  if [ -n "${CHECK_PATTERNS:-}" ]; then cat "$CHECK_PATTERNS"; fi
} | awk 'length($0) >= 4' | sort -u >"$patterns"
if [ ! -s "$patterns" ]; then
  echo "check-artifacts: no search strings" >&2
  exit 2
fi

found=0
for image in "$@"; do
  echo "== $image"
  problem=0
  if ! podman image exists "$image"; then
    echo "   missing image (build it first: deploy/build-image.sh)" >&2
    found=1
    continue
  fi
  root="$work_directory/root"
  rm -rf "$root"
  mkdir -p "$root"
  container=$(podman create "$image")
  # Device nodes and ownership need privileges; only the contents matter here.
  podman export "$container" | tar -x -C "$root" --no-same-owner --no-same-permissions 2>/dev/null || true
  podman rm -f "$container" >/dev/null
  container=""

  version_control=$(find "$root" -name .git -o -name .gitignore -o -name .gitattributes | sed "s|^$root||")
  if [ -n "$version_control" ]; then
    echo "   version control files:"
    echo "$version_control" | sed 's/^/     /'
    problem=1
  fi
  matches=$(grep -rlaiF -f "$patterns" "$root" 2>/dev/null | sed "s|^$root||" || true)
  if [ -n "$matches" ]; then
    echo "   files containing a search string:"
    echo "$matches" | sed 's/^/     /'
    problem=1
  fi
  # Metadata that travels with the image, and the build history.
  if {
    podman image inspect --format '{{.Author}} {{.Comment}} {{json .Config}} {{json .Annotations}}' "$image"
    podman history --no-trunc --format '{{.CreatedBy}} {{.Comment}}' "$image"
  } | grep -qiF -f "$patterns"; then
    echo "   image metadata or build history contains a search string"
    problem=1
  fi
  if [ "$problem" -eq 0 ]; then echo "   clean"; else found=1; fi
done

if [ "$found" -ne 0 ]; then
  echo "check-artifacts: personal data or version control files found" >&2
  exit 1
fi
echo "check-artifacts: no personal data found"
