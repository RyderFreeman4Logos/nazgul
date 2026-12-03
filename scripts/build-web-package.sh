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

# The deployed initializer exposes the externref table under this public name.
# Rename the export in WAT so its type, index, and every instruction stay intact.
binary="$out_dir/nazgul_bg.wasm"
wat=$(mktemp "$out_dir/.nazgul.XXXXXXXX.wat")
trap 'rm -f -- "$wat"' EXIT
wasm-tools print "$binary" | awk '
    /^  \(export "__wbindgen_externrefs" \(table [0-9]+\)\)$/ {
        sub(/__wbindgen_externrefs/, "__wbindgen_export_2")
        renamed++
    }
    { print }
    END {
        if (renamed != 1) {
            print "expected one wasm-bindgen externref table export" > "/dev/stderr"
            exit 1
        }
    }
' > "$wat"
wasm-tools parse "$wat" -o "$binary"
for file in nazgul.js nazgul.d.ts nazgul_bg.wasm.d.ts; do
    grep -qw '__wbindgen_externrefs' "$out_dir/$file"
    sed -i 's/\<__wbindgen_externrefs\>/__wbindgen_export_2/g' "$out_dir/$file"
done
