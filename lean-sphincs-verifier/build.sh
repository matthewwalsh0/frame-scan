#!/usr/bin/env bash
# Builds lib/lean-sphincs-verifier.wasm, the leanSPHINCS verifier Frame Scan checks PROOF frames of 0x81a3 with.
set -euo pipefail
cd "$(dirname "$0")"
rustup target add wasm32-unknown-unknown > /dev/null
cargo build --locked --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/lean_sphincs_verifier.wasm ../lib/lean-sphincs-verifier.wasm
shasum -a 256 ../lib/lean-sphincs-verifier.wasm
