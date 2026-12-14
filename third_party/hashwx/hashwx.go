// Package hashwx embeds the unmodified hashwx.wasm binary (LGPL-3.0, see
// README.md in this directory for provenance and replacement instructions).
package hashwx

import _ "embed"

// WASM is the embedded, unmodified hashwx.wasm module.
//
//go:embed hashwx.wasm
var WASM []byte

// LICENSE is the LGPL-3.0 text covering hashwx.wasm.
//
//go:embed LICENSE
var LICENSE []byte

// GPL is the GPL-3.0 text the LGPL-3.0 incorporates by reference.
//
//go:embed COPYING.GPL
var GPL []byte
