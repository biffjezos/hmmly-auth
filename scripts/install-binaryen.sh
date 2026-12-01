#!/usr/bin/env bash
# Install the pinned binaryen (wasm-opt) from its GitHub release, verified against the pinned SHA-256.
# Usage: scripts/install-binaryen.sh [prefix]     (default: $HOME/.local/binaryen; add <prefix>/bin to PATH)
# Refuses to run while BINARYEN_SHA256 in scripts/toolchain.env is empty. To fill it in: download the
# release asset, download its published `.sha256` file from the same release, check that your own
# `sha256sum` of the tarball equals the published value, then write that value into toolchain.env.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=toolchain.env
. scripts/toolchain.env

if [ -z "${BINARYEN_SHA256:-}" ]; then
  echo "BINARYEN_SHA256 is empty in scripts/toolchain.env: verify the release tarball first (see the header of this script)." >&2
  exit 1
fi

prefix="${1:-$HOME/.local/binaryen}"
name="binaryen-version_${BINARYEN_VERSION}-x86_64-linux.tar.gz"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl --fail --silent --show-error --location -o "$tmp/$name" \
  "https://github.com/WebAssembly/binaryen/releases/download/version_${BINARYEN_VERSION}/$name"
echo "$BINARYEN_SHA256  $tmp/$name" | sha256sum --check --status || { echo "checksum mismatch for $name" >&2; exit 1; }
mkdir -p "$prefix"
tar -xzf "$tmp/$name" -C "$prefix" --strip-components=1
echo "installed binaryen $BINARYEN_VERSION into $prefix; put $prefix/bin on PATH"
