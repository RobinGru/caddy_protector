// Package tablehash provides a test double for hashwx hashers: it answers
// from a recorded table instead of computing hashes.
package tablehash

import (
	"context"
	"encoding/hex"
	"fmt"
	"strconv"
)

// Hasher answers hashwx hashes recorded from the original JS implementation,
// keyed by "<seed hex>:<nonce>"; an unknown pair fails the call loudly.
type Hasher map[string]uint64

// Hash implements the capcore.Hasher interface.
func (h Hasher) Hash(_ context.Context, seed [32]byte, nonce uint64) (uint64, error) {
	k := hex.EncodeToString(seed[:]) + ":" + strconv.FormatUint(nonce, 10)
	v, ok := h[k]
	if !ok {
		return 0, fmt.Errorf("no vector hash for %s", k)
	}
	return v, nil
}
