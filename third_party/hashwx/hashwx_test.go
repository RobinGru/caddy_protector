package hashwx

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestEmbeddedWASMChecksum(t *testing.T) {
	const wantSHA256 = "b1a0dbb3ef444d3c7069e0a5e0a0273ffa4cf8fef62cbbe43761c02f7cd6aff5"
	if len(WASM) != 12541 {
		t.Fatalf("size = %d, want 12541", len(WASM))
	}
	sum := sha256.Sum256(WASM)
	if got := hex.EncodeToString(sum[:]); got != wantSHA256 {
		t.Fatalf("sha256 = %s, want %s", got, wantSHA256)
	}
}
