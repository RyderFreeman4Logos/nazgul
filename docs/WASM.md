# WebAssembly (WASM) Build Guide

Nazgul supports compilation to `wasm32-unknown-unknown` for use in browsers
and other WASM runtimes. This guide covers recommended configurations,
feature selection, and size optimization.

## Quick Start

From the checkout root, compile-check the bindings with `just check-wasm`.
To reproduce the checked-in browser package, install the
`wasm32-unknown-unknown` target for Rust 1.100.1 and put wasm-pack 0.14.0
and wasm-tools 1.264.0 on `PATH`. The locked wasm-bindgen 0.2.104 preserves
the published JavaScript initializer and WebAssembly interface. After wasm-opt
117 optimizes the module, the build sorts the generated cast imports for
reproducible output.

```bash
scripts/build-web-package.sh target/web-package
for file in nazgul.js nazgul.d.ts nazgul_bg.wasm nazgul_bg.wasm.d.ts; do
    cmp "pkg/$file" "target/web-package/$file" || exit 1
done
node --experimental-default-type=module tests/wasm_package.mjs
tsc --noEmit --strict --target esnext --module esnext --moduleResolution bundler tests/wasm_package_types.ts
```

The build script uses the locked release profile and remaps local source paths.
When changing the browser package, update the four files together and run the
Node.js 22+ smoke test against `pkg/nazgul.js`. In browsers, import that module
and call its default initializer; it fetches the adjacent `nazgul_bg.wasm`.

Either initializer caches its first result. After either one succeeds, the
default initializer’s `__wbindgen_wasm_module` property holds the compiled
`WebAssembly.Module`, including when the browser fetched the bytes. TypeScript callers can also compile
the module explicitly with `WebAssembly.compile()` and pass it to either entry
point. Raw hosts can resolve imports and exports by name. Numeric function
names and table slots are assigned during compilation.

## Feature Selection

Nazgul uses Cargo features to control what is compiled. The `wasm` feature
activates `wasm-bindgen` bindings, `std`, and `rand`.

| Target Platform | Recommended Features | Notes |
|-----------------|---------------------|-------|
| Server / Desktop (default) | `default` | Includes `std`, `serde-derive`, `optimized-msm`, `cpu-time` |
| ARM64 / Embedded | `default` | Same as server; no special feature needed |
| WebAssembly | `wasm` | Enables `wasm-bindgen`, `std`, `rand`; excludes `cpu-time` and `pow` module |
| `no_std` (bare metal) | `no_std` | Minimal allocation-only build via `alloc` |

### WASM-Specific Behaviour

For browser builds:

- The `pow` module (proof-of-work / timing model) is excluded — it depends
  on `cpu-time` which requires OS threading APIs.
- The `time_model` binary compiles to a no-op stub.
- `getrandom` is configured with the `js` backend so `OsRng` works in
  browsers via `crypto.getRandomValues`.

## wasm-pack Configuration

Create or update `wasm-pack.toml` at the crate root if you want to
customise the wasm-pack build:

```toml
# No special config is needed — defaults work.
# Override profile settings in Cargo.toml [profile.release] instead.
```

### Recommended Cargo.toml Profile for WASM Release Builds

Add these sections to your workspace or crate `Cargo.toml`:

```toml
[profile.release]
opt-level = "z"       # Optimise for size (smallest .wasm)
lto = true            # Full link-time optimisation
codegen-units = 1     # Better optimisation at the cost of compile time
strip = true          # Strip debug info from the binary
```

If you prefer speed over size, use `opt-level = 3` instead of `"z"`.

## Size Optimisation Tips

1. **`opt-level = "z"` + LTO** — the single biggest win. Combines
   aggressive dead-code elimination with size-oriented codegen.

2. **`codegen-units = 1`** — allows LLVM to optimise across the entire
   crate as one unit. Slower to compile but smaller output.

3. **`strip = true`** — removes debug symbols and names from the final
   `.wasm` file.

4. **`wasm-opt`** — wasm-pack runs `wasm-opt -Oz` automatically in
   release mode. If building manually, install `binaryen` and run:
   ```bash
   wasm-opt -Oz -o output.wasm input.wasm
   ```

5. **`wee_alloc`** (optional) — a tiny allocator (~1 KB vs ~10 KB for
   the default allocator). Add to your crate if every byte counts:
   ```rust
   #[cfg(target_arch = "wasm32")]
   #[global_allocator]
   static ALLOC: wee_alloc::WeeAlloc = wee_alloc::WeeAlloc::INIT;
   ```
   Note: `wee_alloc` is unmaintained as of 2023. Consider `dlmalloc` or
   `lol_alloc` as alternatives if you need a minimal allocator.

6. **Select the required features** — the distributed browser package uses
   `--no-default-features --features wasm` to omit Serde and optimized MSM.
   Cargo excludes the native `cpu-time` dependency on wasm32.

## Cargo Aliases

A convenience alias is defined in `.cargo/config.toml`:

```bash
cargo wasm-check   # Compile-check for wasm32-unknown-unknown
```

This runs:
```
cargo check --target wasm32-unknown-unknown --no-default-features --features wasm
```

## Troubleshooting

### `getrandom` error: "no suitable implementation"

The `getrandom/js` feature is activated automatically for `wasm32` targets
in `Cargo.toml` via:
```toml
[target.'cfg(target_arch = "wasm32")'.dependencies]
getrandom = { version = "0.2", features = ["js"] }
```
If you see this error, make sure your build tool is passing the correct
target triple (`wasm32-unknown-unknown`).

### Binary size is too large

Follow the size optimisation tips above. The most impactful change is
switching from `opt-level = 3` to `opt-level = "z"` with LTO enabled.
