# hashwx.wasm

This directory contains an **unmodified** copy of the HashWX WebAssembly module.

| Property | Value |
| --- | --- |
| Upstream project | [tevador/hashwx](https://github.com/tevador/hashwx) |
| Upstream commit | `74b567a31276a4c5d7cb232a5b7639467f49f961` |
| Obtained via | Cap `capjs-core` 0.1.25 / `@cap.js/wasm` 0.0.8 (`core/vendor/hashwx.wasm` in [tiagozip/cap](https://github.com/tiagozip/cap)) |
| Size | 12 541 bytes |
| SHA-256 | `b1a0dbb3ef444d3c7069e0a5e0a0273ffa4cf8fef62cbbe43761c02f7cd6aff5` |
| License | LGPL-3.0 (`LICENSE`), which incorporates GPL-3.0 (`COPYING.GPL`) |

The binary is embedded unmodified (`hashwx.go`). `internal/hashwx` verifies the
SHA-256 pin above at startup and refuses to run on mismatch. The same file is
served to browsers by the module.

## Replacing or rebuilding the module (LGPL-3.0 §4)

The module is a separate, replaceable file. To use a modified or rebuilt
version:

1. Build `hashwx.wasm` from the upstream sources at the commit above (or your
   modified sources) with a WASM toolchain (see the build notes in the Cap
   repository, `core/scripts/vendor-hashwx.mjs`).
2. Replace `third_party/hashwx/hashwx.wasm`.
3. Update the pinned SHA-256 in `internal/hashwx` and in this README.
4. Rebuild the Go binary.

`update.sh <git-ref> [expected-sha256]` downloads `core/vendor/hashwx.wasm` from the
Cap repository at the given ref, prints its size and SHA-256 (optionally
verifying it) and does not execute any downloaded code.
