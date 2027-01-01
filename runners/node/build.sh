#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
: "${LUTAML_RS_PATH:?set LUTAML_RS_PATH to a lutaml-rs checkout}"
target="${WASM_TARGET_DIR:-$root/target}"
out="${WASM_PORTABLE_OUT:-$root/target/wasm-portable}"
bindgen="${WASM_BINDGEN:-wasm-bindgen}"

# The Node runner exercises portable LML/JSON/FNV/sha256 without the
# canonical-equivalence API; keep the wasm feature set free of `canon`:
# canon-rs pulls leptris-rs, which links the native libleptris and cannot
# build for wasm32-unknown-unknown.
(cd "$LUTAML_RS_PATH" && CARGO_TARGET_DIR="$target" cargo build --locked --release \
  --target wasm32-unknown-unknown --no-default-features --features runtime,wasm)
mkdir -p "$out"
"$bindgen" "$target/wasm32-unknown-unknown/release/lutaml_rs.wasm" \
  --target nodejs --out-dir "$out" --out-name lutaml_rs
