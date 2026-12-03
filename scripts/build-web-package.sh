#!/usr/bin/env bash
set -euo pipefail
out_dir=${1:?usage: build-web-package.sh OUTPUT_DIRECTORY}
cd "$(dirname "$0")/.."

# Panic locations in WASM are public. Keep the registry, toolchain, and checkout paths portable.
rust_src="$(rustc --print sysroot)/lib/rustlib/src/rust"
flags=("--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry/src=/cargo/registry/src"
       "--remap-path-prefix=$rust_src=/rust"
       "--remap-path-prefix=$PWD=/nazgul")
CARGO_ENCODED_RUSTFLAGS=$(IFS=$'\x1f'; printf '%s' "${flags[*]}")
export CARGO_ENCODED_RUSTFLAGS
exec wasm-pack build --release --target web --no-pack --out-dir "$out_dir" \
    -- --locked --no-default-features --features wasm
