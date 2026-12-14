package capcore

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"
)

// Vectors produced by the original capjs-core 0.1.25 (tools/capvectors/gen.mjs).

type vectorFile struct {
	Secret         string `json:"secret"`
	Scope          string `json:"scope"`
	OtherSecret    string `json:"otherSecret"`
	Difficulty     uint64 `json:"difficulty"`
	Count          int    `json:"count"`
	NoncesPerHash  int    `json:"noncesPerHash"`
	ChallengeTTLMs int64  `json:"challengeTtlMs"`
	Hashes         []struct {
		Seed  string `json:"seed"`
		Nonce string `json:"nonce"`
		Hash  string `json:"hash"`
	} `json:"hashes"`
	Cases []struct {
		Name     string `json:"name"`
		NowMs    int64  `json:"nowMs"`
		Scope    string `json:"scope"`
		BodyText string `json:"bodyText"`
		Expect   struct {
			Success bool   `json:"success"`
			Reason  string `json:"reason"`
		} `json:"expect"`
		GoExpect *struct {
			Reason string `json:"reason"`
		} `json:"goExpect"`
	} `json:"cases"`
	Mint []struct {
		Difficulty    uint64 `json:"difficulty"`
		Count         int    `json:"count"`
		NoncesPerHash int    `json:"noncesPerHash"`
		Each          uint64 `json:"each"`
		N             uint64 `json:"n"`
		Length        int    `json:"length"`
	} `json:"mint"`
	MintInvalid []struct {
		Difficulty    uint64 `json:"difficulty"`
		Count         int    `json:"count"`
		NoncesPerHash int    `json:"noncesPerHash"`
		Throws        bool   `json:"throws"`
	} `json:"mintInvalid"`
	JWT []struct {
		Secret      string   `json:"secret"`
		PayloadJSON string   `json:"payloadJson"`
		Token       string   `json:"token"`
		SigHex      string   `json:"sigHex"`
		Tampered    []string `json:"tampered"`
	} `json:"jwt"`
	GCM []struct {
		Secret    string   `json:"secret"`
		Info      string   `json:"info"`
		Plaintext string   `json:"plaintext"`
		Blob      string   `json:"blob"`
		Tampered  []string `json:"tampered"`
	} `json:"gcm"`
}

func loadVectors(tb testing.TB) vectorFile {
	tb.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		tb.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(data, &v); err != nil {
		tb.Fatal(err)
	}
	return v
}

// tableHasher answers hashwx hashes recorded from the original JS
// implementation; an unknown (seed, nonce) pair fails the call loudly.
type tableHasher map[string]uint64

func (h tableHasher) Hash(_ context.Context, seed [32]byte, nonce uint64) (uint64, error) {
	k := hex.EncodeToString(seed[:]) + ":" + strconv.FormatUint(nonce, 10)
	v, ok := h[k]
	if !ok {
		return 0, fmt.Errorf("no vector hash for %s", k)
	}
	return v, nil
}

func newTableHasher(tb testing.TB, v vectorFile) tableHasher {
	tb.Helper()
	h := tableHasher{}
	for _, e := range v.Hashes {
		hash, err := strconv.ParseUint(e.Hash, 10, 64)
		if err != nil {
			tb.Fatal(err)
		}
		h[e.Seed+":"+e.Nonce] = hash
	}
	return h
}

func TestVectorsJWT(t *testing.T) {
	v := loadVectors(t)
	for i, j := range v.JWT {
		secret := []byte(j.Secret)
		if got := jwtSign([]byte(j.PayloadJSON), secret); got != j.Token {
			t.Errorf("jwt %d: sign mismatch\n got %s\nwant %s", i, got, j.Token)
		}
		payload, ok := jwtVerify(j.Token, secret)
		if !ok || string(payload) != j.PayloadJSON {
			t.Errorf("jwt %d: verify failed (ok=%v payload=%q)", i, ok, payload)
		}
		if sig, ok := jwtSigHex(j.Token); !ok || sig != j.SigHex {
			t.Errorf("jwt %d: sigHex = %q, want %q", i, sig, j.SigHex)
		}
		if _, ok := jwtVerify(j.Token, []byte(v.OtherSecret)); ok {
			t.Errorf("jwt %d: verified with wrong secret", i)
		}
		for k, tok := range j.Tampered {
			if _, ok := jwtVerify(tok, secret); ok {
				t.Errorf("jwt %d tampered %d verified: %s", i, k, tok)
			}
		}
	}
}

func TestVectorsGCM(t *testing.T) {
	for i, g := range loadVectors(t).GCM {
		secret := []byte(g.Secret)
		pt, err := decryptGCM(g.Blob, secret, g.Info)
		if err != nil || string(pt) != g.Plaintext {
			t.Errorf("gcm %d: decrypt = %q, %v; want %q", i, pt, err, g.Plaintext)
		}
		if _, err := decryptGCM(g.Blob, secret, "cap:enc-v1"); err == nil {
			t.Errorf("gcm %d: decrypted with wrong info", i)
		}
		for k, b := range g.Tampered {
			if _, err := decryptGCM(b, secret, g.Info); err == nil {
				t.Errorf("gcm %d tampered %d decrypted", i, k)
			}
		}
		// Round trip through our own encryptor.
		blob, err := encryptGCM([]byte(g.Plaintext), secret, g.Info, fixedRand())
		if err != nil {
			t.Fatal(err)
		}
		if pt, err := decryptGCM(blob, secret, g.Info); err != nil || string(pt) != g.Plaintext {
			t.Errorf("gcm %d: round trip = %q, %v", i, pt, err)
		}
	}
}

func TestVectorsMint(t *testing.T) {
	v := loadVectors(t)
	for _, m := range v.Mint {
		s, err := New(Config{Secret: []byte(v.Secret), Difficulty: m.Difficulty, Count: m.Count, NoncesPerHash: m.NoncesPerHash}, tableHasher{}, NewMemoryNonceStore(10))
		if err != nil {
			t.Fatalf("%+v: %v", m, err)
		}
		ch, err := s.Challenge("a", time.Unix(1, 0))
		if err != nil {
			t.Fatal(err)
		}
		if len(ch.Challenges) != m.Length {
			t.Errorf("%+v: %d challenges, want %d", m, len(ch.Challenges), m.Length)
		}
		for _, c := range ch.Challenges {
			p := c.Payload.(hashwxSpec)
			if p.D != m.Each || p.N != m.N {
				t.Errorf("%+v: payload d=%d n=%d, want d=%d n=%d", m, p.D, p.N, m.Each, m.N)
			}
		}
	}
	for _, m := range v.MintInvalid {
		if !m.Throws {
			t.Fatalf("vector %+v should throw upstream", m)
		}
		// Zero values select defaults in Config (contract), so only the
		// out-of-range values are errors here.
		if m.Difficulty == 0 || m.Count == 0 || m.NoncesPerHash == 0 {
			continue
		}
		if _, err := New(Config{Secret: []byte(v.Secret), Difficulty: m.Difficulty, Count: m.Count, NoncesPerHash: m.NoncesPerHash}, tableHasher{}, NewMemoryNonceStore(10)); err == nil {
			t.Errorf("%+v: New accepted invalid config", m)
		}
	}
}

// TestVectorsRedeem validates tokens and solutions generated by the original
// capjs-core and expects the same verdicts (or the documented stricter Go
// verdict via goExpect), in recorded order so replay state matches.
func TestVectorsRedeem(t *testing.T) {
	v := loadVectors(t)
	srv, err := New(Config{
		Secret: []byte(v.Secret), Difficulty: v.Difficulty, Count: v.Count, NoncesPerHash: v.NoncesPerHash,
		ChallengeTTL: time.Duration(v.ChallengeTTLMs) * time.Millisecond,
	}, newTableHasher(t, v), NewMemoryNonceStore(1000))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			wantSuccess, wantReason := c.Expect.Success, c.Expect.Reason
			if c.GoExpect != nil {
				wantSuccess, wantReason = false, c.GoExpect.Reason
			}
			var res Result
			req, err := DecodeRedeemRequest([]byte(c.BodyText))
			if err != nil {
				res = Result{Reason: ReasonInvalidBody}
			} else {
				res = srv.Redeem(context.Background(), c.Scope, req, time.UnixMilli(c.NowMs))
			}
			if res.Err != nil {
				t.Fatalf("internal error: %v", res.Err)
			}
			if res.Success != wantSuccess || res.Reason != wantReason {
				t.Fatalf("got success=%v reason=%q, want success=%v reason=%q", res.Success, res.Reason, wantSuccess, wantReason)
			}
		})
	}
}

// TestGoMintedChallengesForNode mints challenges with several configurations
// and writes them to $CAPCORE_GO_VECTORS_OUT (default: a temp file). The node
// script tools/capvectors/check-go.mjs solves them with the original
// implementation and validates them with the original validateChallenge.
// This test itself does not need Node.
func TestGoMintedChallengesForNode(t *testing.T) {
	secret := []byte("go-minted-secret-0123456789abcdef")
	type entry struct {
		Name      string    `json:"name"`
		Scope     string    `json:"scope"`
		Challenge Challenge `json:"challenge"`
	}
	configs := []struct {
		name  string
		scope string
		cfg   Config
	}{
		{"default_shape_small", "example.com", Config{Difficulty: 64, NoncesPerHash: 16}},
		{"rounding_half_up", "example.com", Config{Difficulty: 10, Count: 4, NoncesPerHash: 1}},
		{"single_challenge", "sub.example.org", Config{Difficulty: 8, Count: 1, NoncesPerHash: 3}},
		{"count_three", "example.com", Config{Difficulty: 1000 / 20, Count: 3, NoncesPerHash: 7}},
		{"unicode_scope", "bücher.example", Config{Difficulty: 16, Count: 2, NoncesPerHash: 2}},
		{"empty_scope", "", Config{Difficulty: 16, Count: 2, NoncesPerHash: 2}},
		{"large_n", "example.com", Config{Difficulty: 32, Count: 2, NoncesPerHash: 1 << 20}},
	}
	now := time.Now()
	entries := make([]entry, 0, len(configs))
	for _, c := range configs {
		c.cfg.Secret = secret
		// Always-valid hasher: only minting and token shape are under test.
		srv, err := New(c.cfg, constHasher(0), NewMemoryNonceStore(100))
		if err != nil {
			t.Fatal(err)
		}
		ch, err := srv.Challenge(c.scope, now)
		if err != nil {
			t.Fatal(err)
		}
		sols := make([]Solution, len(ch.Challenges))
		for i := range sols {
			sols[i] = NewSolution(json.RawMessage(`"0"`))
		}
		if r := srv.Redeem(context.Background(), c.scope, RedeemRequest{Token: ch.Token, Solutions: sols}, now); !r.Success {
			t.Fatalf("%s: own redeem failed: %+v", c.name, r)
		}
		entries = append(entries, entry{c.name, c.scope, ch})
	}
	out := os.Getenv("CAPCORE_GO_VECTORS_OUT")
	if out == "" {
		out = t.TempDir() + "/go-challenges.json"
	}
	data, err := json.MarshalIndent(map[string]any{"secret": string(secret), "entries": entries}, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

type constHasher uint64

func (h constHasher) Hash(context.Context, [32]byte, uint64) (uint64, error) { return uint64(h), nil }
