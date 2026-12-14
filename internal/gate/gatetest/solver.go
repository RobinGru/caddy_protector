// Package gatetest solves hashwx challenges for tests. It is a brute-force
// reference implementation and only suitable for low difficulties.
package gatetest

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strconv"

	"github.com/RobinGru/caddy_protector/v2/internal/capcore"
)

// Solution is one element of the redeem body's "solutions" array.
// Instrumentation entries cannot be solved without a browser and stay empty
// ({}), which the server rejects as instr_missing.
type Solution struct {
	Nonce string `json:"nonce,omitempty"`
}

// Solve finds a nonce for every hashwx sub-challenge of ch.
func Solve(ctx context.Context, h capcore.Hasher, ch capcore.Challenge) ([]Solution, error) {
	solutions := make([]Solution, 0, len(ch.Challenges))
	for i, spec := range ch.Challenges {
		if spec.Protocol == "instrumentation" {
			solutions = append(solutions, Solution{})
			continue
		}
		raw, err := json.Marshal(spec.Payload)
		if err != nil {
			return nil, err
		}
		var p struct {
			C string `json:"c"`
			D uint64 `json:"d"`
			N uint64 `json:"n"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
		challenge, err := hex.DecodeString(p.C)
		if err != nil || p.D == 0 || p.N == 0 {
			return nil, fmt.Errorf("challenge %d: invalid payload", i)
		}
		target := math.MaxUint64 / p.D
		found := false
		for nonce := uint64(0); nonce < 1<<24; nonce++ {
			buf := make([]byte, len(challenge)+8)
			copy(buf, challenge)
			binary.LittleEndian.PutUint64(buf[len(challenge):], nonce/p.N)
			got, err := h.Hash(ctx, sha256.Sum256(buf), nonce)
			if err != nil {
				return nil, err
			}
			if got <= target {
				solutions = append(solutions, Solution{Nonce: strconv.FormatUint(nonce, 10)})
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("challenge %d: no nonce found", i)
		}
	}
	return solutions, nil
}

// RedeemBody builds the JSON body of a redeem request.
func RedeemBody(token string, solutions []Solution, state string) []byte {
	body, err := json.Marshal(map[string]any{"token": token, "solutions": solutions, "state": state})
	if err != nil {
		panic(err) // plain strings and structs cannot fail
	}
	return body
}
