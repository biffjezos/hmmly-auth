#!/usr/bin/env bash
# Build the browser client and write what a release publishes next to it:
#   SHA256SUMS  sha256 of every built file (what scripts/verify-release.sh rebuilds and compares)
#   SRI         sha384 integrity values, for <script integrity="..."> and fetch(url, { integrity })
#   BUILD-INFO  the exact tools and inputs (no dates, so the same inputs give the same file)
# Usage: scripts/release-assets.sh [out-dir]        (default: dist/release)
# Env:   RELEASE_ALLOW_UNPINNED=1  accept a binaryen other than the pinned one (local trials only; recorded as UNPINNED)
#        ALLOW_DIRTY=1             accept uncommitted changes (local trials only)
# Other variables of scripts/build-wasm.sh (WASM_TARGET, MAX_WASM_BYTES) apply too.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=toolchain.env
. scripts/toolchain.env

out="${1:-dist/release}"

if [ -z "${ALLOW_DIRTY:-}" ] && [ -n "$(git status --porcelain)" ]; then
  echo "uncommitted changes: a release is built from a commit (ALLOW_DIRTY=1 for a local trial)" >&2
  exit 1
fi

binaryen="$(wasm-opt --version 2>/dev/null || echo missing)"
case "$binaryen" in
  "wasm-opt version ${BINARYEN_VERSION} "*) pinned="" ;;
  *)
    if [ -z "${RELEASE_ALLOW_UNPINNED:-}" ]; then
      echo "binaryen is '$binaryen', pinned is version $BINARYEN_VERSION (scripts/install-binaryen.sh); RELEASE_ALLOW_UNPINNED=1 for a local trial" >&2
      exit 1
    fi
    pinned=" UNPINNED (pinned is $BINARYEN_VERSION)" ;;
esac

scripts/build-wasm.sh "$out"

cd "$out"
files="$(ls | grep -E '\.(wasm|js|ts)$' | LC_ALL=C sort)"
# shellcheck disable=SC2086
sha256sum $files > SHA256SUMS
for f in $files; do
  case "$f" in *.wasm|*.js) printf '%s sha384-%s\n' "$f" "$(openssl dgst -sha384 -binary "$f" | base64 -w0)" ;; esac
done > SRI
cd - >/dev/null

{
  echo "commit: $(git rev-parse HEAD)"
  # In CI the tag is the ref being built (a detached checkout may not carry the tag locally).
  if [ "${GITHUB_REF_TYPE:-}" = tag ]; then echo "tag: $GITHUB_REF_NAME"; else echo "tag: $(git describe --tags --exact-match 2>/dev/null || echo none)"; fi
  echo "cargo-lock-sha256: $(sha256sum Cargo.lock | cut -d' ' -f1)"
  echo "rust-toolchain: $(grep -E '^channel' rust-toolchain.toml | cut -d'"' -f2)"
  echo "rustc: $(rustc -vV | grep -E '^(release|commit-hash)' | tr '\n' ' ')"
  echo "cargo: $(cargo --version)"
  echo "wasm-bindgen: $(wasm-bindgen --version | cut -d' ' -f2)"
  echo "binaryen: ${binaryen}${pinned}"
  echo "target: wasm32-unknown-unknown (profile release, see Cargo.toml at the commit)"
} > "$out/BUILD-INFO"

echo "wrote $out/SHA256SUMS, $out/SRI, $out/BUILD-INFO"
