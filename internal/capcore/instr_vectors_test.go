package capcore

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// TestGoMintedInstrumentationForNode mints instrumentation challenges (block
// checks off and on) and writes them to $CAPCORE_GO_INSTR_OUT (default: a temp
// file). tools/capvectors/check-go-instr.mjs runs their scripts in real
// Chromium and Firefox and validates the results with the original
// capjs-core validateChallenge. This test itself does not need Node or a
// browser.
func TestGoMintedInstrumentationForNode(t *testing.T) {
	secret := []byte("go-minted-secret-0123456789abcdef")
	type entry struct {
		Name      string    `json:"name"`
		Scope     string    `json:"scope"`
		Block     bool      `json:"block"`
		Challenge Challenge `json:"challenge"`
	}
	entries := make([]entry, 0, 2)
	for _, block := range []bool{false, true} {
		srv, err := New(Config{
			Secret: secret, Difficulty: 64, Count: 2, NoncesPerHash: 16,
			Instrumentation: true, BlockAutomatedBrowsers: block,
		}, constHasher(0), NewMemoryNonceStore(100))
		if err != nil {
			t.Fatal(err)
		}
		name := "instr_block_off"
		if block {
			name = "instr_block_on"
		}
		ch, err := srv.Challenge("example.com", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry{name, "example.com", block, ch})
	}
	out := os.Getenv("CAPCORE_GO_INSTR_OUT")
	if out == "" {
		out = t.TempDir() + "/go-instr-challenges.json"
	}
	data, err := json.MarshalIndent(map[string]any{"secret": string(secret), "entries": entries}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestInstrBrowserFixtures redeems challenges minted by the original capjs-core
// and solved in real Chromium/Firefox (tools/capvectors/gen-instr-browser.mjs)
// with the Go port and expects the verdict, risk flags and blockedBy of the
// original.
func TestInstrBrowserFixtures(t *testing.T) {
	data, err := os.ReadFile("testdata/instr-browser-fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Secret        string `json:"secret"`
		Scope         string `json:"scope"`
		Difficulty    uint64 `json:"difficulty"`
		Count         int    `json:"count"`
		NoncesPerHash int    `json:"noncesPerHash"`
		Fixtures      []struct {
			Name      string                               `json:"name"`
			Block     bool                                 `json:"block"`
			NowMs     int64                                `json:"nowMs"`
			Token     string                               `json:"token"`
			Solutions []Solution                           `json:"solutions"`
			Hashes    []struct{ Seed, Nonce, Hash string } `json:"hashes"`
			Original  struct {
				Success   bool     `json:"success"`
				Reason    string   `json:"reason"`
				RiskFlags []string `json:"riskFlags"`
			} `json:"original"`
			Verdict *struct {
				Valid     bool     `json:"valid"`
				Reason    string   `json:"reason"`
				RiskFlags []string `json:"riskFlags"`
				BlockedBy []string `json:"blockedBy"`
			} `json:"verdict"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Fixtures) < 6 {
		t.Fatalf("only %d fixtures", len(file.Fixtures))
	}
	for _, fx := range file.Fixtures {
		hasher := tableHasher{}
		for _, h := range fx.Hashes {
			v, err := strconv.ParseUint(h.Hash, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			hasher[h.Seed+":"+h.Nonce] = v
		}
		srv, err := New(Config{
			Secret: []byte(file.Secret), Difficulty: file.Difficulty, Count: file.Count, NoncesPerHash: file.NoncesPerHash,
			Instrumentation: true, BlockAutomatedBrowsers: fx.Block,
		}, hasher, NewMemoryNonceStore(10))
		if err != nil {
			t.Fatal(err)
		}
		r := srv.Redeem(context.Background(), file.Scope, RedeemRequest{Token: fx.Token, Solutions: fx.Solutions}, time.UnixMilli(fx.NowMs))
		if r.Success != fx.Original.Success || r.Reason != fx.Original.Reason {
			t.Errorf("%s: Go %+v, original success=%v reason=%q", fx.Name, r, fx.Original.Success, fx.Original.Reason)
			continue
		}
		if fx.Verdict == nil {
			continue // blocked path: no instrumentation result to compare
		}
		if r.Success && !slices.Equal(r.RiskFlags, fx.Verdict.RiskFlags) {
			t.Errorf("%s: riskFlags %v, original %v", fx.Name, r.RiskFlags, fx.Verdict.RiskFlags)
		}
		if !slices.Equal(r.BlockedBy, fx.Verdict.BlockedBy) {
			t.Errorf("%s: blockedBy %v, original %v", fx.Name, r.BlockedBy, fx.Verdict.BlockedBy)
		}
		if r.Success && !slices.Equal(r.RiskFlags, fx.Original.RiskFlags) {
			t.Errorf("%s: riskFlags %v differ from validateChallenge %v", fx.Name, r.RiskFlags, fx.Original.RiskFlags)
		}
	}
}
