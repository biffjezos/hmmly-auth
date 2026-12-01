#!/usr/bin/env bash
# Rebuild the browser client from this checkout and compare it with a published SHA256SUMS.
# Usage: scripts/verify-release.sh path/to/SHA256SUMS      (run it on the tagged commit, with the pinned tools)
# Exit 0: the files rebuild byte for byte. Anything else: they do not, and the diff shows which.
set -euo pipefail
cd "$(dirname "$0")/.."
expected="$(realpath "$1")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
scripts/release-assets.sh "$tmp/out" >/dev/null
if diff -u "$expected" "$tmp/out/SHA256SUMS"; then
  echo "reproduced: the rebuilt files match $1"
else
  echo "MISMATCH: the rebuilt files differ from $1" >&2
  exit 1
fi
