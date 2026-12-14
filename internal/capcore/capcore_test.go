package capcore

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var testSecret = []byte("unit-test-secret-0123456789abcdef")

var t0 = time.UnixMilli(1_700_000_000_000)

// fixedRand returns a deterministic randomness source.
func fixedRand() io.Reader {
	b := make([]byte, 4096)
	for i := range b {
		b[i] = byte(i*7 + 3)
	}
	return bytes.NewReader(b)
}

func newServer(tb testing.TB, h Hasher, store NonceStore, mod func(*Config)) *Server {
	tb.Helper()
	cfg := Config{Secret: testSecret, Difficulty: 64, Count: 4, NoncesPerHash: 16}
	if mod != nil {
		mod(&cfg)
	}
	if store == nil {
		store = NewMemoryNonceStore(1000)
	}
	s, err := New(cfg, h, store)
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

func sols(n int, nonce string) []Solution {
	out := make([]Solution, n)
	for i := range out {
		out[i] = NewSolution(json.RawMessage(strconv.Quote(nonce)))
	}
	return out
}

func mustChallenge(tb testing.TB, s *Server, scope string) Challenge {
	tb.Helper()
	ch, err := s.Challenge(scope, t0)
	if err != nil {
		tb.Fatal(err)
	}
	return ch
}

func redeem(s *Server, scope string, ch Challenge, now time.Time) Result {
	return s.Redeem(context.Background(), scope, RedeemRequest{Token: ch.Token, Solutions: sols(len(ch.Challenges), "0")}, now)
}

func TestNewValidation(t *testing.T) {
	h, st := constHasher(0), NewMemoryNonceStore(1)
	bad := []Config{
		{Secret: []byte("short")},
		{Secret: testSecret, Difficulty: maxHashwxDifficulty + 1},
		{Secret: testSecret, Count: maxHashwxCount + 1},
		{Secret: testSecret, Count: -1},
		{Secret: testSecret, NoncesPerHash: maxHashwxNoncesPerHash + 1},
		{Secret: testSecret, ChallengeTTL: -time.Second},
	}
	for i, c := range bad {
		if _, err := New(c, h, st); err == nil {
			t.Errorf("config %d accepted", i)
		}
	}
	if _, err := New(Config{Secret: testSecret}, nil, st); err == nil {
		t.Error("nil hasher accepted")
	}
	if _, err := New(Config{Secret: testSecret}, h, nil); err == nil {
		t.Error("nil store accepted")
	}
	s, err := New(Config{Secret: testSecret}, h, st)
	if err != nil {
		t.Fatal(err)
	}
	if s.cfg.Difficulty != 400000 || s.cfg.Count != 4 || s.cfg.NoncesPerHash != 65536 ||
		s.cfg.ChallengeTTL != 10*time.Minute || s.cfg.TokenTTL != 20*time.Minute {
		t.Errorf("defaults: %+v", s.cfg)
	}
}

func TestChallengeShape(t *testing.T) {
	s := newServer(t, constHasher(0), nil, nil)
	ch := mustChallenge(t, s, "example.com")
	raw, err := json.Marshal(ch)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"token", "format", "challenges", "expires"} {
		if _, ok := generic[k]; !ok {
			t.Errorf("missing key %q", k)
		}
	}
	if len(generic) != 4 || generic["format"] != float64(2) {
		t.Errorf("unexpected shape: %s", raw)
	}
	if ch.Expires != t0.UnixMilli()+600000 {
		t.Errorf("expires = %d", ch.Expires)
	}
	for _, c := range ch.Challenges {
		p, ok := c.Payload.(hashwxSpec)
		if c.Protocol != "hashwx" || !ok || len(p.C) != 64 || p.D != 16 || p.N != 16 {
			t.Errorf("bad challenge: %+v", c)
		}
	}
	// Token payload field order and content.
	payload, ok := jwtVerify(ch.Token, testSecret)
	if !ok {
		t.Fatal("own token does not verify")
	}
	var tp tokenPayload
	if err := json.Unmarshal(payload, &tp); err != nil {
		t.Fatal(err)
	}
	if tp.F != 2 || tp.SK != "example.com" || tp.Iat != t0.UnixMilli() || tp.Exp != ch.Expires || len(tp.N) != 32 {
		t.Errorf("payload: %+v", tp)
	}
	if !bytes.HasPrefix(payload, []byte(`{"f":2,"n":"`)) {
		t.Errorf("payload field order: %s", payload)
	}
}

func TestChallengeDeterministicWithInjectedRand(t *testing.T) {
	mk := func() Challenge {
		s := newServer(t, constHasher(0), nil, func(c *Config) { c.Rand = fixedRand() })
		return mustChallenge(t, s, "a")
	}
	a, b := mk(), mk()
	// GCM IV, nonce and c all come from Rand, so tokens are identical.
	if a.Token != b.Token {
		t.Error("same Rand and time must give identical tokens")
	}
	c := mustChallenge(t, newServer(t, constHasher(0), nil, nil), "a")
	if c.Token == a.Token {
		t.Error("crypto/rand tokens must differ from fixed ones")
	}
}

func TestChallengeRandFailure(t *testing.T) {
	s := newServer(t, constHasher(0), nil, func(c *Config) { c.Rand = bytes.NewReader(nil) })
	if _, err := s.Challenge("a", t0); err == nil {
		t.Fatal("expected error from exhausted Rand")
	}
}

func TestRedeemFlow(t *testing.T) {
	s := newServer(t, constHasher(0), nil, nil)
	ch := mustChallenge(t, s, "example.com")

	r := redeem(s, "example.com", ch, t0.Add(time.Second))
	if !r.Success || r.Reason != "" || r.Err != nil || !r.Expires.Equal(t0.Add(time.Second+20*time.Minute)) {
		t.Fatalf("first redeem: %+v", r)
	}
	if r := redeem(s, "example.com", ch, t0.Add(time.Second)); r.Success || r.Reason != ReasonAlreadyRedeemed {
		t.Fatalf("replay: %+v", r)
	}
}

func TestRedeemFailureReasons(t *testing.T) {
	s := newServer(t, constHasher(0), nil, nil)
	ch := mustChallenge(t, s, "example.com")
	ok := sols(4, "0")
	tests := []struct {
		name  string
		scope string
		req   RedeemRequest
		now   time.Time
		want  string
	}{
		{"missing token", "example.com", RedeemRequest{Solutions: ok}, t0, ReasonMissingToken},
		{"missing solutions", "example.com", RedeemRequest{Token: ch.Token}, t0, ReasonMissingSolutions},
		{"wrong scope", "other.com", RedeemRequest{Token: ch.Token, Solutions: ok}, t0, ReasonScopeMismatch},
		{"empty scope vs bound scope", "", RedeemRequest{Token: ch.Token, Solutions: ok}, t0, ReasonScopeMismatch},
		{"expired", "example.com", RedeemRequest{Token: ch.Token, Solutions: ok}, time.UnixMilli(ch.Expires + 1), ReasonExpired},
		{"short", "example.com", RedeemRequest{Token: ch.Token, Solutions: ok[:3]}, t0, ReasonInvalidSolutions},
		{"long", "example.com", RedeemRequest{Token: ch.Token, Solutions: sols(5, "0")}, t0, ReasonInvalidSolutions},
		{"empty list", "example.com", RedeemRequest{Token: ch.Token, Solutions: []Solution{}}, t0, ReasonInvalidSolutions},
		{"zero-value solution", "example.com", RedeemRequest{Token: ch.Token, Solutions: make([]Solution, 4)}, t0, ReasonInvalidSolution},
		{"garbage token", "example.com", RedeemRequest{Token: "a.b.c", Solutions: ok}, t0, ReasonInvalidToken},
		{"oversized token", "example.com", RedeemRequest{Token: string(bytes.Repeat([]byte("a"), maxTokenLen+1)), Solutions: ok}, t0, ReasonInvalidToken},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := s.Redeem(context.Background(), tc.scope, tc.req, tc.now)
			if r.Success || r.Reason != tc.want {
				t.Fatalf("got %+v, want reason %q", r, tc.want)
			}
		})
	}
	// None of the failures consumed the token.
	if r := redeem(s, "example.com", ch, t0); !r.Success {
		t.Fatalf("token was consumed by a failed attempt: %+v", r)
	}
}

func TestRedeemWrongSecret(t *testing.T) {
	a := newServer(t, constHasher(0), nil, nil)
	b := newServer(t, constHasher(0), nil, func(c *Config) { c.Secret = []byte("a-completely-different-secret-value") })
	ch := mustChallenge(t, a, "x")
	if r := redeem(b, "x", ch, t0); r.Reason != ReasonInvalidToken {
		t.Fatalf("got %+v", r)
	}
}

func TestRedeemTokenWithGoodSignatureButBrokenContent(t *testing.T) {
	s := newServer(t, constHasher(0), nil, nil)
	ev, _ := encryptGCM([]byte(`{"expected":"nope"}`), testSecret, gcmInfoFormat2, fixedRand())
	evNotJSON, _ := encryptGCM([]byte(`xx`), testSecret, gcmInfoFormat2, fixedRand())
	evWrongInfo, _ := encryptGCM([]byte(`{"expected":[]}`), testSecret, "cap:enc-v1", fixedRand())
	exp := t0.UnixMilli() + 1000
	mk := func(p string) string { return jwtSign([]byte(p), testSecret) }
	tokens := map[string]struct{ tok, want string }{
		"not json":       {mk(`nope`), ReasonInvalidToken},
		"format 1":       {mk(`{"n":"x","c":1,"s":1,"d":1,"exp":` + strconv.FormatInt(exp, 10) + `}`), ReasonInvalidToken},
		"no exp":         {mk(`{"f":2,"sk":"x"}`), ReasonExpired},
		"ev not decrypt": {mk(`{"f":2,"sk":"x","exp":` + strconv.FormatInt(exp, 10) + `,"ev":"AAAA"}`), ReasonInvalidToken},
		"ev wrong info":  {mk(`{"f":2,"sk":"x","exp":` + strconv.FormatInt(exp, 10) + `,"ev":"` + evWrongInfo + `"}`), ReasonInvalidToken},
		"ev not json":    {mk(`{"f":2,"sk":"x","exp":` + strconv.FormatInt(exp, 10) + `,"ev":"` + evNotJSON + `"}`), ReasonInvalidToken},
		"expected str":   {mk(`{"f":2,"sk":"x","exp":` + strconv.FormatInt(exp, 10) + `,"ev":"` + ev + `"}`), ReasonInvalidToken},
	}
	for name, tc := range tokens {
		r := s.Redeem(context.Background(), "x", RedeemRequest{Token: tc.tok, Solutions: sols(1, "0")}, t0)
		if r.Success || r.Reason != tc.want {
			t.Errorf("%s: got %+v, want %q", name, r, tc.want)
		}
	}
}

func TestRedeemUnknownProtocolInExpected(t *testing.T) {
	s := newServer(t, constHasher(0), nil, nil)
	evBlob, _ := encryptGCM([]byte(`{"expected":[{"protocol":"rsw","y":"00"}]}`), testSecret, gcmInfoFormat2, fixedRand())
	tok := jwtSign([]byte(`{"f":2,"sk":"x","exp":`+strconv.FormatInt(t0.UnixMilli()+1000, 10)+`,"ev":"`+evBlob+`"}`), testSecret)
	r := s.Redeem(context.Background(), "x", RedeemRequest{Token: tok, Solutions: sols(1, "0")}, t0)
	if r.Success || r.Reason != ReasonInvalidSolution {
		t.Fatalf("got %+v", r)
	}
}

// recordingHasher records calls and returns a configurable value.
type recordingHasher struct {
	mu    sync.Mutex
	seeds [][32]byte
	nonce []uint64
	ret   uint64
	err   error
}

func (h *recordingHasher) Hash(_ context.Context, seed [32]byte, nonce uint64) (uint64, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seeds = append(h.seeds, seed)
	h.nonce = append(h.nonce, nonce)
	return h.ret, h.err
}

func TestHashwxFormulasAndBoundary(t *testing.T) {
	h := &recordingHasher{}
	s := newServer(t, h, nil, func(c *Config) { c.Difficulty = 40; c.Count = 4; c.NoncesPerHash = 16 }) // d = 10
	ch := mustChallenge(t, s, "x")
	target := uint64(math.MaxUint64 / 10)

	nonces := []string{"0", "15", "16", "18446744073709551615"}
	var req RedeemRequest
	req.Token = ch.Token
	for _, n := range nonces {
		req.Solutions = append(req.Solutions, NewSolution(json.RawMessage(`"`+n+`"`)))
	}
	h.ret = target // exactly at target: accepted
	if r := s.Redeem(context.Background(), "x", req, t0); !r.Success {
		t.Fatalf("hash == target rejected: %+v", r)
	}
	for i, spec := range ch.Challenges {
		p := spec.Payload.(hashwxSpec)
		c := mustHex(t, p.C)
		nonce, _ := strconv.ParseUint(nonces[i], 10, 64)
		if h.nonce[i] != nonce {
			t.Errorf("nonce %d: %d", i, h.nonce[i])
		}
		buf := append(append([]byte{}, c...), make([]byte, 8)...)
		binary.LittleEndian.PutUint64(buf[32:], nonce/16)
		if want := sha256Sum(buf); h.seeds[i] != want {
			t.Errorf("seed %d mismatch", i)
		}
	}

	ch2 := mustChallenge(t, s, "x")
	h.ret = target + 1 // one above: rejected
	req.Token = ch2.Token
	if r := s.Redeem(context.Background(), "x", req, t0); r.Success || r.Reason != ReasonInvalidSolution {
		t.Fatalf("hash == target+1 accepted: %+v", r)
	}
}

func TestHasherErrorIsInternalAndDoesNotConsume(t *testing.T) {
	boom := errors.New("pool closed")
	h := &recordingHasher{err: boom}
	s := newServer(t, h, nil, nil)
	ch := mustChallenge(t, s, "x")
	r := redeem(s, "x", ch, t0)
	if r.Success || r.Reason != ReasonInternal || !errors.Is(r.Err, boom) || !errors.Is(r.Err, errInternal) {
		t.Fatalf("got %+v", r)
	}
	h.err = nil
	if r := redeem(s, "x", ch, t0); !r.Success {
		t.Fatalf("retry after internal error failed: %+v", r)
	}
}

func TestContextIsPassedToHasher(t *testing.T) {
	var got atomic.Value
	s := newServer(t, hasherFunc(func(ctx context.Context, _ [32]byte, _ uint64) (uint64, error) {
		got.Store(ctx.Value(ctxKey{}))
		return 0, nil
	}), nil, nil)
	ch := mustChallenge(t, s, "x")
	ctx := context.WithValue(context.Background(), ctxKey{}, "v")
	s.Redeem(ctx, "x", RedeemRequest{Token: ch.Token, Solutions: sols(4, "0")}, t0)
	if got.Load() != "v" {
		t.Fatal("context not forwarded")
	}
}

type ctxKey struct{}
type hasherFunc func(context.Context, [32]byte, uint64) (uint64, error)

func (f hasherFunc) Hash(ctx context.Context, s [32]byte, n uint64) (uint64, error) {
	return f(ctx, s, n)
}

func TestNonceStoreFull(t *testing.T) {
	s := newServer(t, constHasher(0), NewMemoryNonceStore(1), nil)
	a, b := mustChallenge(t, s, "x"), mustChallenge(t, s, "x")
	if r := redeem(s, "x", a, t0); !r.Success {
		t.Fatal(r)
	}
	if r := redeem(s, "x", b, t0); r.Success || r.Reason != ReasonNonceStoreFull {
		t.Fatalf("got %+v", r)
	}
	if r := redeem(s, "x", a, t0); r.Reason != ReasonAlreadyRedeemed {
		t.Fatalf("replay on full store: %+v", r)
	}
	// After a's TTL elapsed (exp = t0+10m, ttl measured at redeem time) b fits.
	if r := redeem(s, "x", b, t0.Add(9*time.Minute)); r.Reason != ReasonNonceStoreFull && !r.Success {
		t.Fatalf("got %+v", r)
	}
}

// storeSpy records the key and ttl passed to the store.
type storeSpy struct {
	key string
	ttl time.Duration
}

func (s *storeSpy) TryConsume(k string, ttl time.Duration, _ time.Time) (bool, bool) {
	s.key, s.ttl = k, ttl
	return true, false
}

func TestReplayKeyAndTTL(t *testing.T) {
	spy := &storeSpy{}
	s := newServer(t, constHasher(0), spy, nil)
	ch := mustChallenge(t, s, "x")
	now := t0.Add(90 * time.Second)
	if r := redeem(s, "x", ch, now); !r.Success {
		t.Fatal(r)
	}
	want, _ := jwtSigHex(ch.Token)
	if spy.key != want {
		t.Errorf("key = %q, want signature hex %q", spy.key, want)
	}
	if spy.ttl != 510*time.Second+time.Millisecond {
		t.Errorf("ttl = %v, want exp-now+1ms = 510.001s", spy.ttl)
	}
	// exp == now -> the record must still cover the expiry millisecond.
	ch2 := mustChallenge(t, s, "x")
	redeem(s, "x", ch2, time.UnixMilli(ch2.Expires))
	if spy.ttl != time.Millisecond {
		t.Errorf("ttl = %v, want 1ms", spy.ttl)
	}
}

// A token is redeemable through the millisecond of its exp; a second redeem
// at exactly exp must still be a replay.
func TestReplayAtExactExpiry(t *testing.T) {
	s := newServer(t, constHasher(0), nil, nil)
	ch := mustChallenge(t, s, "x")
	if r := redeem(s, "x", ch, time.UnixMilli(ch.Expires-1)); !r.Success {
		t.Fatal(r)
	}
	if r := redeem(s, "x", ch, time.UnixMilli(ch.Expires)); r.Reason != ReasonAlreadyRedeemed {
		t.Fatalf("redeem at exp: %+v", r)
	}
	if r := redeem(s, "x", ch, time.UnixMilli(ch.Expires+1)); r.Reason != ReasonExpired {
		t.Fatalf("redeem after exp: %+v", r)
	}
}

func TestConcurrentRedeemOnlyOneWins(t *testing.T) {
	s := newServer(t, constHasher(0), nil, nil)
	ch := mustChallenge(t, s, "x")
	var wins, replays atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch r := redeem(s, "x", ch, t0); {
			case r.Success:
				wins.Add(1)
			case r.Reason == ReasonAlreadyRedeemed:
				replays.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || replays.Load() != 63 {
		t.Fatalf("wins=%d replays=%d", wins.Load(), replays.Load())
	}
}

func TestConcurrentChallengeAndRedeem(t *testing.T) {
	s := newServer(t, constHasher(0), NewMemoryNonceStore(10000), nil)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				ch, err := s.Challenge("x", t0)
				if err != nil {
					t.Error(err)
					return
				}
				if r := redeem(s, "x", ch, t0); !r.Success {
					t.Errorf("%+v", r)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestParseNonce(t *testing.T) {
	valid := map[string]uint64{
		`"0"`: 0, `"123"`: 123, `"007"`: 7, `"18446744073709551615"`: math.MaxUint64,
		`"00000000000000000001"`: 1, `"5"`: 5,
		`0`: 0, `7`: 7, `9007199254740991`: 9007199254740991,
	}
	for in, want := range valid {
		if got, ok := parseNonce(json.RawMessage(in)); !ok || got != want {
			t.Errorf("parseNonce(%s) = %d, %v; want %d", in, got, ok, want)
		}
	}
	invalid := []string{
		``, `null`, `true`, `false`, `{}`, `[]`, `[1]`, `"`, `""`, `"-1"`, `"+1"`, `" 1"`, `"1 "`, `"1\n"`, `"1e3"`, `"1.0"`,
		`"0x1"`, `"abc"`, `"18446744073709551616"`, `"99999999999999999999"`, `"000000000000000000001"`, `"١"`,
		`-1`, `-0`, `1.5`, `1e3`, `5e0`, `5.0`, `01`, `+1`, `9007199254740992`, `18446744073709551615`, `1E2`, `NaN`,
	}
	for _, in := range invalid {
		if got, ok := parseNonce(json.RawMessage(in)); ok {
			t.Errorf("parseNonce(%q) accepted: %d", in, got)
		}
	}
}

func TestPerChallengeDifficultyMatchesMathRound(t *testing.T) {
	for d := uint64(1); d <= 300; d++ {
		for c := 1; c <= 64; c++ {
			want := uint64(math.Max(1, math.Floor(float64(d)/float64(c)+0.5)))
			if got := perChallengeDifficulty(d, c); got != want {
				t.Fatalf("d=%d c=%d: got %d want %d", d, c, got, want)
			}
		}
	}
}

func TestDecodeRedeemRequest(t *testing.T) {
	req, err := DecodeRedeemRequest([]byte(` {"token":"t","solutions":[{"nonce":"1"},5,null],"state":"s"}`))
	if err != nil || req.Token != "t" || len(req.Solutions) != 3 || !req.Solutions[0].valid || req.Solutions[1].valid || req.Solutions[2].valid {
		t.Fatalf("%+v, %v", req, err)
	}
	for _, body := range []string{``, `null`, `5`, `"x"`, `[]`, `{`, `{"token":"t"} x`} {
		if _, err := DecodeRedeemRequest([]byte(body)); !errors.Is(err, ErrInvalidBody) {
			t.Errorf("%q: err = %v", body, err)
		}
	}
	req, err = DecodeRedeemRequest([]byte(`{"token":5,"solutions":"x"}`))
	if err != nil || req.Token != "" || req.Solutions != nil {
		t.Errorf("lenient decode: %+v, %v", req, err)
	}
	req, _ = DecodeRedeemRequest([]byte(`{"Token":"t","Solutions":[]}`))
	if req.Token != "" || req.Solutions != nil {
		t.Errorf("keys must be case-sensitive: %+v", req)
	}
	req, _ = DecodeRedeemRequest([]byte(`{"solutions":[]}`))
	if req.Solutions == nil {
		t.Error("empty array must stay non-nil")
	}
}

func FuzzRedeem(f *testing.F) {
	s := newServer(f, constHasher(0), NewMemoryNonceStore(100), nil)
	ch, err := s.Challenge("x", t0)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(`{"token":"` + ch.Token + `","solutions":[{"nonce":"1"},{"nonce":2},{"nonce":"x"},{}]}`))
	f.Add([]byte(`{"token":"a.b.c","solutions":null}`))
	f.Add([]byte(`{"solutions":[[],null,5,"x",{"nonce":null}]}`))
	f.Add([]byte(`[`))
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := DecodeRedeemRequest(data)
		if err != nil {
			return
		}
		r := s.Redeem(context.Background(), "x", req, t0)
		if r.Success && r.Reason != "" || !r.Success && r.Reason == "" {
			t.Fatalf("inconsistent result %+v", r)
		}
		if r.Err != nil {
			t.Fatalf("internal error: %v", r.Err)
		}
	})
}

func FuzzParseNonce(f *testing.F) {
	for _, s := range []string{`"1"`, `5`, `"-1"`, `1e3`, `null`, `"`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if v, ok := parseNonce(json.RawMessage(data)); ok {
			// Accepted values must be canonical decimal integers in some form.
			var s string
			if json.Unmarshal(data, &s) != nil {
				s = string(bytes.TrimSpace(data))
			}
			if n, err := strconv.ParseUint(s, 10, 64); err != nil || n != v {
				t.Fatalf("accepted %q as %d", data, v)
			}
		}
	})
}

func TestDecodeRedeemRequestBoundsSolutions(t *testing.T) {
	body := func(n int) []byte {
		return []byte(`{"token":"t","solutions":[` + strings.TrimSuffix(strings.Repeat("{},", n), ",") + `]}`)
	}
	if req, err := DecodeRedeemRequest(body(maxSolutions)); err != nil || len(req.Solutions) != maxSolutions {
		t.Fatalf("%d solutions: %d, %v", maxSolutions, len(req.Solutions), err)
	}
	for _, n := range []int{maxSolutions + 1, 85000} {
		if _, err := DecodeRedeemRequest(body(n)); !errors.Is(err, ErrTooManySolutions) {
			t.Errorf("%d solutions: err = %v", n, err)
		}
	}
	// Non-array, malformed and deeply nested elements stay bounded and valid.
	if _, err := DecodeRedeemRequest([]byte(`{"solutions":[{"nonce":"1"},5,[[[]]],null,"x"]}`)); err != nil {
		t.Fatalf("mixed elements: %v", err)
	}
}

// BenchmarkDecodeRedeemRequestOversized shows the allocation of the largest
// body the gate accepts (256 KiB of "{}," elements): it must stay far below
// the former unbounded materialisation of ~85k elements (about 72 MB).
func BenchmarkDecodeRedeemRequestOversized(b *testing.B) {
	body := []byte(`{"token":"t","solutions":[` + strings.Repeat("{},", 85000) + `{}]}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := DecodeRedeemRequest(body); !errors.Is(err, ErrTooManySolutions) {
			b.Fatal(err)
		}
	}
}

func TestDecodeRedeemRequestOversizedAllocatesLittle(t *testing.T) {
	body := []byte(`{"token":"t","solutions":[` + strings.Repeat("{},", 85000) + `{}]}`)
	allocs := testing.AllocsPerRun(3, func() { _, _ = DecodeRedeemRequest(body) })
	if allocs > 2000 {
		t.Fatalf("%v allocations for an oversized solutions array", allocs)
	}
}
