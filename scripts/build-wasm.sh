#!/usr/bin/env bash
# Build the browser client the way every consumer should: size-optimized.
#   cargo build (release) -> wasm-bindgen (names removed) -> wasm-opt -Oz
# Usage: scripts/build-wasm.sh [out-dir]      (default: dist/wasm)
# Env:   WASM_TARGET=web|bundler|no-modules|nodejs  (default web)
#        WASM_FEATURES=panic-hook                    (default none; readable panics cost size)
#        MAX_WASM_BYTES=200000                       (optional budget; the build fails if exceeded)
set -euo pipefail

out="${1:-dist/wasm}"
target="${WASM_TARGET:-web}"
raw="target/wasm32-unknown-unknown/release/hmmly_auth_wasm.wasm"
wasm="$out/hmmly_auth_wasm_bg.wasm"

# wasm-bindgen's CLI must match the library version in Cargo.lock exactly.
want="$(awk '/^name = "wasm-bindgen"$/ {getline; gsub(/[^0-9.]/, "", $0); print; exit}' Cargo.lock)"
have="$(wasm-bindgen --version 2>/dev/null | awk '{print $2}')"
if [ "$have" != "$want" ]; then
  echo "wasm-bindgen CLI is '${have:-missing}', Cargo.lock needs $want: cargo install wasm-bindgen-cli --version $want --locked" >&2
  exit 1
fi

# Make the output independent of where it is built: no absolute path of this checkout, of cargo's
# home (registry sources) or of rustup's home ends up in the file. The `/rustc/<commit>/` paths are
# already fixed by the toolchain pinned in rust-toolchain.toml.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$PWD=/build --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup"
cargo build --locked -p hmmly-auth-wasm --target wasm32-unknown-unknown --release ${WASM_FEATURES:+--features "$WASM_FEATURES"}
rm -rf "$out"
wasm-bindgen --target "$target" --remove-name-section --remove-producers-section --out-dir "$out" "$raw"
before="$(stat -c %s "$wasm")"

if command -v wasm-opt >/dev/null; then
  # Explicit features so older binaryen releases accept what current rustc emits.
  wasm-opt -Oz --enable-bulk-memory --enable-sign-ext --enable-nontrapping-float-to-int \
    --enable-mutable-globals --enable-reference-types --enable-multivalue "$wasm" -o "$wasm.opt"
  mv "$wasm.opt" "$wasm"
else
  echo "warning: wasm-opt (binaryen) not found; skipping the -Oz pass" >&2
fi

after="$(stat -c %s "$wasm")"
echo "wasm: $before bytes after wasm-bindgen, $after bytes final ($wasm)"
if [ -n "${MAX_WASM_BYTES:-}" ] && [ "$after" -gt "$MAX_WASM_BYTES" ]; then
  echo "over budget: $after > $MAX_WASM_BYTES" >&2
  exit 1
fi
