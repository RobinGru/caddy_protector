package capcore

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"
	"testing"
	"time"

	"github.com/RobinGru/caddy_protector/v2/internal/hashwx"
)

// TestRealPoolMatchesOriginalHashes checks the wazero pool against every
// hash recorded from the original JS implementation.
func TestRealPoolMatchesOriginalHashes(t *testing.T) {
	v := loadVectors(t)
	pool, err := hashwx.NewPool(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close(context.Background()) }()
	for _, e := range v.Hashes {
		var seed [32]byte
		b, err := hex.DecodeString(e.Seed)
		if err != nil || len(b) != 32 {
			t.Fatal(e.Seed)
		}
		copy(seed[:], b)
		nonce, _ := strconv.ParseUint(e.Nonce, 10, 64)
		want, _ := strconv.ParseUint(e.Hash, 10, 64)
		got, err := pool.Hash(context.Background(), seed, nonce)
		if err != nil || got != want {
			t.Fatalf("seed %s nonce %s: got %d, %v; want %d", e.Seed, e.Nonce, got, err, want)
		}
	}
}

// TestRealPoolEndToEnd solves a challenge in Go with the real hasher and
// redeems it.
func TestRealPoolEndToEnd(t *testing.T) {
	pool, err := hashwx.NewPool(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close(context.Background()) }()
	s := newServer(t, pool, nil, nil) // difficulty 64 -> d = 16 per challenge
	ch := mustChallenge(t, s, "example.com")

	req := RedeemRequest{Token: ch.Token}
	for _, c := range ch.Challenges {
		p := c.Payload.(hashwxSpec)
		cb := mustHex(t, p.C)
		var found bool
		for nonce := uint64(0); nonce < 100000 && !found; nonce++ {
			h, err := pool.Hash(context.Background(), hashwxSeed(cb, nonce/p.N), nonce)
			if err != nil {
				t.Fatal(err)
			}
			if h <= math.MaxUint64/p.D {
				req.Solutions = append(req.Solutions, NewSolution(json.RawMessage(`"`+strconv.FormatUint(nonce, 10)+`"`)))
				found = true
			}
		}
		if !found {
			t.Fatal("no solution found")
		}
	}
	if r := s.Redeem(context.Background(), "example.com", req, t0.Add(time.Second)); !r.Success {
		t.Fatalf("%+v", r)
	}
	if r := s.Redeem(context.Background(), "example.com", req, t0.Add(time.Second)); r.Reason != ReasonAlreadyRedeemed {
		t.Fatalf("%+v", r)
	}
}
