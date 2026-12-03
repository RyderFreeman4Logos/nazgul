#!/usr/bin/env bash
set -euo pipefail
out_dir=${1:?usage: build-web-package.sh OUTPUT_DIRECTORY}
cd "$(dirname "$0")/.."
if ! command -v wasm-tools >/dev/null; then
    echo "wasm-tools is required to build the web package" >&2
    exit 1
fi

# Panic locations in WASM are public. Keep the registry, toolchain, and checkout paths portable.
rust_src="$(rustc --print sysroot)/lib/rustlib/src/rust"
flags=("--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry/src=/cargo/registry/src"
       "--remap-path-prefix=$rust_src=/rust"
       "--remap-path-prefix=$PWD=/nazgul")
CARGO_ENCODED_RUSTFLAGS=$(IFS=$'\x1f'; printf '%s' "${flags[*]}")
export CARGO_ENCODED_RUSTFLAGS
wasm-pack build --release --target web --no-pack --out-dir "$out_dir" \
    -- --locked --no-default-features --features wasm

# wasm-bindgen 0.2.104 assigns cast imports in hash-map iteration order.
# Symbolic function references let the assembler update every affected index.
binary="$out_dir/nazgul_bg.wasm"
wat=$(mktemp "$out_dir/.nazgul.XXXXXXXX.wat")
trap 'rm -f -- "$wat"' EXIT
wasm-tools print --name-unnamed "$binary" | awk '
    /^  \(import "wbg" "__wbindgen_cast_/ {
        print | "LC_ALL=C sort"
        sorting = 1
        next
    }
    sorting {
        if (close("LC_ALL=C sort") != 0) exit 1
        sorting = 0
    }
    { print }
' > "$wat"
# Discard the temporary symbolic names after assembly, preserving release metadata.
wasm-tools parse "$wat" | wasm-tools strip --delete '^name$' -o "$binary"
