package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap/zaptest"

	"github.com/RobinGru/caddy_protector/v2/internal/capcore"
	"github.com/RobinGru/caddy_protector/v2/internal/gate/gatetest"
	"github.com/RobinGru/caddy_protector/v2/internal/hashwx"
	"github.com/RobinGru/caddy_protector/v2/internal/widget"
)

const testHost = "example.com"

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	gate  *Gate
	pool  *hashwx.Pool
	core  *capcore.Server
	clock *fakeClock
}

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func newEnv(t *testing.T, mod func(*Config)) *env {
	t.Helper()
	pool, err := hashwx.NewPool(t.Context(), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	core, err := capcore.New(capcore.Config{Secret: key(3), Difficulty: 40}, pool, capcore.NewMemoryNonceStore(100))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Core:                       core,
		Prefix:                     "/__cp/",
		AllowFor:                   time.Hour,
		Cookie:                     CookieConfig{Name: "cp", Path: "/", Secure: true, HTTPOnly: true, SameSite: http.SameSiteLaxMode},
		ReturnStateKey:             key(1),
		CookieKey:                  key(2),
		ChallengeRateLimit:         100,
		CookieMaxRequestsPerMinute: 5,
		CookieMaxIPs:               2,
		Logger:                     zaptest.NewLogger(t),
		Now:                        clock.now,
	}
	if mod != nil {
		mod(&cfg)
	}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &env{gate: g, pool: pool, core: core, clock: clock}
}

func (e *env) do(method, path, ip, ua string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, "http://"+testHost+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", ua)
	rr := httptest.NewRecorder()
	e.gate.ServeEndpoint(rr, req, ip)
	return rr
}

// solve runs challenge + solving and returns the redeem body for state.
func (e *env) redeemBody(t *testing.T, state string) []byte {
	t.Helper()
	rr := e.do(http.MethodPost, "/__cp/challenge", "192.0.2.1", "UA", []byte(`{}`))
	if rr.Code != http.StatusOK {
		t.Fatalf("challenge status = %d: %s", rr.Code, rr.Body)
	}
	var ch capcore.Challenge
	if err := json.Unmarshal(rr.Body.Bytes(), &ch); err != nil {
		t.Fatal(err)
	}
	sols, err := gatetest.Solve(t.Context(), e.pool, ch)
	if err != nil {
		t.Fatal(err)
	}
	return gatetest.RedeemBody(ch.Token, sols, state)
}

func (e *env) state(t *testing.T, path string) string {
	t.Helper()
	s, err := e.gate.NewReturnState(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func cookieRequest(rr *httptest.ResponseRecorder, ua string) *http.Request {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+testHost+"/x", nil)
	req.Header.Set("User-Agent", ua)
	for _, c := range rr.Result().Cookies() {
		req.AddCookie(c)
	}
	return req
}

func TestEndToEndRedeemIssuesCookie(t *testing.T) {
	e := newEnv(t, nil)
	rr := e.do(http.MethodPost, "/__cp/redeem", "192.0.2.1", "UA", e.redeemBody(t, e.state(t, "/protected?x=1")))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body)
	}
	var res map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res["success"] != true || res["returnTo"] != "/protected?x=1" {
		t.Fatalf("response = %v", res)
	}
	if rr.Header().Get("Cache-Control") != "no-store" || rr.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("cache headers = %v", rr.Header())
	}
	if !e.gate.CheckCookie(cookieRequest(rr, "UA"), "192.0.2.1") {
		t.Fatal("cookie not accepted")
	}
}

func TestRedeemReplayIsRetryableConflict(t *testing.T) {
	e := newEnv(t, nil)
	body := e.redeemBody(t, e.state(t, "/"))
	if rr := e.do(http.MethodPost, "/__cp/redeem", "192.0.2.1", "UA", body); rr.Code != http.StatusOK {
		t.Fatalf("first status = %d", rr.Code)
	}
	rr := e.do(http.MethodPost, "/__cp/redeem", "192.0.2.1", "UA", body)
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), `"retry":true`) {
		t.Fatalf("replay = %d %s", rr.Code, rr.Body)
	}
	if len(rr.Result().Cookies()) != 0 {
		t.Fatal("replay must not set a cookie")
	}
}

func TestRedeemWrongScopeIsRejected(t *testing.T) {
	e := newEnv(t, nil)
	body := e.redeemBody(t, e.state(t, "/"))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://other.example/__cp/redeem", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	e.gate.ServeEndpoint(rr, req, "192.0.2.1")
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), capcore.ReasonScopeMismatch) {
		t.Fatalf("scope = %d %s", rr.Code, rr.Body)
	}
}

type fakeCore struct{ result capcore.Result }

func (fakeCore) Challenge(string, time.Time) (capcore.Challenge, error) {
	return capcore.Challenge{}, nil
}

func (f fakeCore) Redeem(context.Context, string, capcore.RedeemRequest, time.Time) capcore.Result {
	return f.result
}

func TestRedeemResultMapping(t *testing.T) {
	tests := []struct {
		name   string
		result capcore.Result
		status int
		retry  bool
		after  bool
	}{
		{"invalid solution", capcore.Result{Reason: capcore.ReasonInvalidSolution}, 403, false, false},
		{"invalid token", capcore.Result{Reason: capcore.ReasonInvalidToken}, 403, false, false},
		{"missing token", capcore.Result{Reason: capcore.ReasonMissingToken}, 400, false, false},
		{"expired", capcore.Result{Reason: capcore.ReasonExpired}, 410, true, false},
		{"already redeemed", capcore.Result{Reason: capcore.ReasonAlreadyRedeemed}, 409, true, false},
		{"nonce store full", capcore.Result{Reason: capcore.ReasonNonceStoreFull}, 503, true, true},
		{"pool timeout", capcore.Result{Reason: capcore.ReasonInternal, Err: context.DeadlineExceeded}, 503, true, true},
		{"unknown reason", capcore.Result{Reason: "neu"}, 403, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, func(c *Config) { c.Core = fakeCore{tt.result} })
			body := gatetest.RedeemBody("t", nil, e.state(t, "/"))
			rr := e.do(http.MethodPost, "/__cp/redeem", "192.0.2.1", "UA", body)
			if rr.Code != tt.status {
				t.Fatalf("status = %d, want %d", rr.Code, tt.status)
			}
			if got := strings.Contains(rr.Body.String(), `"retry":true`); got != tt.retry {
				t.Fatalf("retry = %v, body %s", got, rr.Body)
			}
			if got := rr.Header().Get("Retry-After") != ""; got != tt.after {
				t.Fatalf("Retry-After = %q", rr.Header().Get("Retry-After"))
			}
			if len(rr.Result().Cookies()) != 0 {
				t.Fatal("failure must not set a cookie")
			}
		})
	}
}

// TestRedeemInstrumentationMapping pins every instrumentation reason: only the
// technical failures are retryable 410, all others deliberate 403.
func TestRedeemInstrumentationMapping(t *testing.T) {
	gone := map[string]bool{"instr_timeout": true, "instr_stale": true}
	reasons := []string{
		"instr_timeout", "instr_stale", "instr_missing", "instr_corrupted", "instr_expired", "instr_failed",
		"instr_csp_blocked", "instr_natives_tampered", "instr_env_failed", "instr_script_failed",
		"instr_automated_browser", "failed_challenge", "instr_oversized", "instr_host_unreachable",
		"instr_isolated", "instr_widget_outdated", "instr_wasm_available", "instr_automated_interaction",
		"instr_probe_missing", "missing_meta", "missing_output", "id_mismatch", "invalid_state",
		"invalid_meta", "behavior_missing", "behavior_agent", "behavior_automated", "behavior_no_interaction",
	}
	for _, reason := range reasons {
		t.Run(reason, func(t *testing.T) {
			if _, ok := redeemOutcomes[reason]; !ok {
				t.Fatal("no explicit mapping")
			}
			e := newEnv(t, func(c *Config) {
				c.Core = fakeCore{capcore.Result{Reason: reason, BlockedBy: []string{"x"}}}
			})
			body := gatetest.RedeemBody("t", nil, e.state(t, "/"))
			rr := e.do(http.MethodPost, "/__cp/redeem", "192.0.2.1", "UA", body)
			status := http.StatusForbidden
			if gone[reason] {
				status = http.StatusGone
			}
			if rr.Code != status {
				t.Fatalf("status = %d, want %d", rr.Code, status)
			}
			if got := strings.Contains(rr.Body.String(), `"retry":true`); got != gone[reason] {
				t.Fatalf("retry = %v, body %s", got, rr.Body)
			}
		})
	}
}

func TestRedeemBodyLimit(t *testing.T) {
	e := newEnv(t, nil)
	big := strings.Repeat("a", maxRedeemBodyBytes+1)
	rr := e.do(http.MethodPost, "/__cp/redeem", "192.0.2.1", "UA", []byte(`{"token":"`+big+`"}`))
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rr.Code)
	}
}

func TestRedeemRejectsMalformedRequests(t *testing.T) {
	e := newEnv(t, nil)
	valid := e.state(t, "/")
	tests := []struct {
		name        string
		body        string
		contentType string
		status      int
	}{
		{"not json object", `[]`, "application/json", 400},
		{"missing state", `{"token":"t","solutions":[]}`, "application/json", 400},
		{"tampered state", `{"token":"t","solutions":[],"state":"` + valid + `x"}`, "application/json", 403},
		{"wrong content type", `{}`, "text/plain", 415},
		{"too large", `{"token":"` + strings.Repeat("a", maxRedeemBodyBytes) + `"}`, "application/json", 413},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+testHost+"/__cp/redeem", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", tt.contentType)
			rr := httptest.NewRecorder()
			e.gate.ServeEndpoint(rr, req, "192.0.2.1")
			if rr.Code != tt.status {
				t.Fatalf("status = %d, want %d (%s)", rr.Code, tt.status, rr.Body)
			}
		})
	}
}

func TestExpiredReturnStateIsRejected(t *testing.T) {
	e := newEnv(t, nil)
	state := e.state(t, "/")
	e.clock.advance(returnStateValidFor + time.Second)
	rr := e.do(http.MethodPost, "/__cp/redeem", "192.0.2.1", "UA", gatetest.RedeemBody("t", nil, state))
	if rr.Code != http.StatusGone || !strings.Contains(rr.Body.String(), `"state_expired"`) || strings.Contains(rr.Body.String(), "retry") {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body)
	}
}

func TestAPIMethodsAndClientIP(t *testing.T) {
	e := newEnv(t, nil)
	for _, name := range []string{"challenge", "redeem"} {
		rr := e.do(http.MethodGet, "/__cp/"+name, "192.0.2.1", "UA", nil)
		if rr.Code != http.StatusMethodNotAllowed || rr.Header().Get("Allow") != http.MethodPost {
			t.Fatalf("%s GET = %d Allow=%q", name, rr.Code, rr.Header().Get("Allow"))
		}
	}
	if rr := e.do(http.MethodPost, "/__cp/challenge", "kaputt", "UA", []byte(`{}`)); rr.Code != http.StatusBadRequest {
		t.Fatalf("invalid IP status = %d", rr.Code)
	}
}

func TestRateLimitAnswers429WithRetryAfter(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.ChallengeRateLimit = 3 })
	for i := 0; i < 3; i++ {
		if rr := e.do(http.MethodPost, "/__cp/challenge", "192.0.2.1", "UA", []byte(`{}`)); rr.Code != http.StatusOK {
			t.Fatalf("attempt %d status = %d", i, rr.Code)
		}
	}
	rr := e.do(http.MethodPost, "/__cp/redeem", "192.0.2.1", "UA", []byte(`{}`))
	if rr.Code != http.StatusTooManyRequests || rr.Header().Get("Retry-After") != "20" {
		t.Fatalf("limited = %d Retry-After=%q", rr.Code, rr.Header().Get("Retry-After"))
	}
	if rr := e.do(http.MethodPost, "/__cp/challenge", "192.0.2.2", "UA", []byte(`{}`)); rr.Code != http.StatusOK {
		t.Fatalf("other IP status = %d", rr.Code)
	}
	e.clock.advance(20 * time.Second)
	if rr := e.do(http.MethodPost, "/__cp/challenge", "192.0.2.1", "UA", []byte(`{}`)); rr.Code != http.StatusOK {
		t.Fatalf("after refill status = %d", rr.Code)
	}
}

func TestRateLimiterEvictsLeastRecentlyUsedWhenFull(t *testing.T) {
	l := newRateLimiter(30)
	now := time.Unix(1_800_000_000, 0)
	addrN := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}) }
	for i := 0; i < maxRateLimitEntries; i++ {
		if allowed, _, evicted := l.allow(addrN(i), now); !allowed || evicted {
			t.Fatalf("entry %d allowed=%v evicted=%v", i, allowed, evicted)
		}
	}
	// Client 0 exhausts its bucket and stays recently used.
	for i := 1; i < 30; i++ {
		l.allow(addrN(0), now)
	}
	if allowed, _, _ := l.allow(addrN(0), now); allowed {
		t.Fatal("client 0 not limited")
	}
	// A flood of fresh clients is always served from its own fresh bucket and
	// evicts the least recently used entries, never the active client 0.
	for i := maxRateLimitEntries; i < maxRateLimitEntries+400; i++ {
		allowed, _, evicted := l.allow(addrN(i), now)
		if !allowed || !evicted {
			t.Fatalf("new client %d: allowed=%v evicted=%v", i, allowed, evicted)
		}
		if i%100 == 0 {
			l.allow(addrN(0), now) // keep client 0 recent
		}
	}
	if l.clients.entries.len() != maxRateLimitEntries {
		t.Fatalf("entries = %d", l.clients.entries.len())
	}
	if allowed, _, _ := l.allow(addrN(0), now); allowed {
		t.Fatal("recently used client 0 was evicted (bucket reset)")
	}
	// Idle entries are swept.
	l.allow(netip.MustParseAddr("192.0.2.1"), now.Add(time.Minute))
	if l.clients.entries.len() != 1 {
		t.Fatalf("entries = %d, want 1", l.clients.entries.len())
	}
}

func TestRateLimiterIPv6PrefixAggregate(t *testing.T) {
	l := newRateLimiter(2)
	now := time.Unix(1_800_000_000, 0)
	// Distinct /64s of one /48 are limited together after 2*prefixFactor attempts.
	allowedCount := 0
	for i := 0; i < 200; i++ {
		addr := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 1, byte(i >> 8), byte(i)})
		if ok, _, _ := l.allow(addr, now); ok {
			allowedCount++
		}
	}
	if allowedCount != 2*prefixFactor {
		t.Fatalf("one /48 got %d attempts, want %d", allowedCount, 2*prefixFactor)
	}
	// Another /48 and IPv4 clients are unaffected.
	if ok, _, _ := l.allow(netip.MustParseAddr("2001:db8:2::1"), now); !ok {
		t.Fatal("other /48 locked out")
	}
	if ok, _, _ := l.allow(netip.MustParseAddr("192.0.2.1"), now); !ok {
		t.Fatal("IPv4 client locked out")
	}
}

func TestRateLimiterSharesIPv6Prefix(t *testing.T) {
	l := newRateLimiter(2)
	now := time.Unix(1_800_000_000, 0)
	for _, ip := range []string{"2001:db8:1:2::1", "2001:db8:1:2:ffff::9"} {
		if allowed, _, _ := l.allow(netip.MustParseAddr(ip), now); !allowed {
			t.Fatalf("%s rejected", ip)
		}
	}
	if allowed, _, _ := l.allow(netip.MustParseAddr("2001:db8:1:2:abcd::1"), now); allowed {
		t.Fatal("same /64 did not share the bucket")
	}
	if allowed, _, _ := l.allow(netip.MustParseAddr("2001:db8:1:3::1"), now); !allowed {
		t.Fatal("other /64 shares the bucket")
	}
}

func TestSharedStateSurvivesNewGate(t *testing.T) {
	state := NewState(100, 5, 2)
	e1 := newEnv(t, func(c *Config) { c.State = state })
	rr := issueCookie(t, e1, "UA")
	e2 := newEnv(t, func(c *Config) { c.State = state })
	if e1.gate.limiter != e2.gate.limiter || e1.gate.budget != e2.gate.budget {
		t.Fatal("state not shared")
	}
	for i := 0; i < 5; i++ {
		if !e1.gate.CheckCookie(cookieRequest(rr, "UA"), "192.0.2.1") {
			t.Fatalf("request %d rejected", i)
		}
	}
	if e2.gate.CheckCookie(cookieRequest(rr, "UA"), "192.0.2.1") {
		t.Fatal("budget was not shared with the second gate")
	}
}

func issueCookie(t *testing.T, e *env, ua string) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
	req.Header.Set("User-Agent", ua)
	if err := e.gate.writeCookie(rr, req, e.clock.now()); err != nil {
		t.Fatal(err)
	}
	return rr
}

func TestCookieBoundToUserAgent(t *testing.T) {
	e := newEnv(t, nil)
	rr := issueCookie(t, e, "Browser/1")
	if !e.gate.CheckCookie(cookieRequest(rr, "Browser/1"), "192.0.2.1") {
		t.Fatal("matching UA rejected")
	}
	if e.gate.CheckCookie(cookieRequest(rr, "Other/2"), "192.0.2.1") {
		t.Fatal("different UA accepted")
	}
}

func TestCookieBoundToHost(t *testing.T) {
	e := newEnv(t, nil)
	rr := issueCookie(t, e, "UA") // issued for "/" on the request's host
	req := cookieRequest(rr, "UA")
	if !e.gate.CheckCookie(req, "192.0.2.1") {
		t.Fatal("same host rejected")
	}
	req.Host = strings.ToUpper(testHost) + ":8443"
	if !e.gate.CheckCookie(req, "192.0.2.1") {
		t.Fatal("same normalized host (case, port) rejected")
	}
	req.Host = "other.example.org"
	if e.gate.CheckCookie(req, "192.0.2.1") {
		t.Fatal("cookie accepted on another host with the same secret")
	}
}

func TestCookieRejectsTamperingExpiryAndVersion(t *testing.T) {
	e := newEnv(t, nil)
	rr := issueCookie(t, e, "UA")
	req := cookieRequest(rr, "UA")
	req.Header.Set("Cookie", "cp="+rr.Result().Cookies()[0].Value+"x")
	if e.gate.CheckCookie(req, "192.0.2.1") {
		t.Fatal("tampered cookie accepted")
	}
	if !e.gate.CheckCookie(cookieRequest(rr, "UA"), "192.0.2.1") {
		t.Fatal("valid cookie rejected")
	}
	e.clock.advance(time.Hour + time.Second)
	if e.gate.CheckCookie(cookieRequest(rr, "UA"), "192.0.2.1") {
		t.Fatal("expired cookie accepted")
	}
	// A v1 cookie (no id/ua) signed with the right key is still invalid.
	old, err := signValue(map[string]any{"v": 1, "iat": 1, "exp": e.clock.now().Add(time.Hour).Unix()}, e.gate.cookieKey)
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "cp", Value: old})
	if e.gate.CheckCookie(req, "192.0.2.1") {
		t.Fatal("v1 cookie accepted")
	}
}

func TestCookieRequestBudget(t *testing.T) {
	e := newEnv(t, nil) // 5 requests per minute
	rr := issueCookie(t, e, "UA")
	for i := 0; i < 5; i++ {
		if !e.gate.CheckCookie(cookieRequest(rr, "UA"), "192.0.2.1") {
			t.Fatalf("request %d rejected", i)
		}
	}
	if e.gate.CheckCookie(cookieRequest(rr, "UA"), "192.0.2.1") {
		t.Fatal("request over budget accepted")
	}
	e.clock.advance(time.Minute)
	if !e.gate.CheckCookie(cookieRequest(rr, "UA"), "192.0.2.1") {
		t.Fatal("budget did not reset after a minute")
	}
}

func TestCookieIPBudget(t *testing.T) {
	e := newEnv(t, nil) // 2 distinct IPs
	rr := issueCookie(t, e, "UA")
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.1"} {
		if !e.gate.CheckCookie(cookieRequest(rr, "UA"), ip) {
			t.Fatalf("%s rejected", ip)
		}
	}
	if e.gate.CheckCookie(cookieRequest(rr, "UA"), "192.0.2.3") {
		t.Fatal("third IP accepted")
	}
	if !e.gate.CheckCookie(cookieRequest(rr, "UA"), "192.0.2.2") {
		t.Fatal("known IP rejected after a refused IP")
	}
	// IPv6 addresses of one /64 count as one IP.
	rr6 := issueCookie(t, e, "UA")
	for _, ip := range []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"} {
		if !e.gate.CheckCookie(cookieRequest(rr6, "UA"), ip) {
			t.Fatalf("%s rejected", ip)
		}
	}
}

func TestCookieBudgetFullDropsInactiveThenEvictsOldest(t *testing.T) {
	b := newCookieBudget(10, 10)
	now := time.Unix(1_800_000_000, 0)
	addr := netip.MustParseAddr("192.0.2.1")
	for i := 0; i < maxBudgetEntries; i++ {
		if r := b.allow("id"+strconv.Itoa(i), addr, now.Add(24*time.Hour), now); r != "" {
			t.Fatalf("entry %d: %s", i, r)
		}
	}
	if b.entries.len() != maxBudgetEntries {
		t.Fatalf("entries = %d", b.entries.len())
	}
	// Everything is recent: the least recently active entry makes room.
	if r := b.allow("new-id", addr, now.Add(time.Hour), now); r != "" {
		t.Fatalf("new id when full = %q", r)
	}
	if b.entries.len() != maxBudgetEntries {
		t.Fatalf("entries after eviction = %d", b.entries.len())
	}
	if _, ok := b.entries.get("id0"); ok {
		t.Fatal("least recently active entry id0 was kept")
	}
	// After the idle time all old entries are swept.
	later := now.Add(budgetIdle + time.Minute)
	if r := b.allow("later-id", addr, later.Add(time.Hour), later); r != "" {
		t.Fatalf("after idle sweep = %q", r)
	}
	if b.entries.len() != 1 {
		t.Fatalf("entries after idle sweep = %d, want 1", b.entries.len())
	}
}

func TestAssets(t *testing.T) {
	e := newEnv(t, nil)
	names := append([]string{}, widget.Names()...)
	names = append(names, WASMName)
	served := 0
	for _, name := range names {
		if name == widget.TemplateName {
			if rr := e.do(http.MethodGet, "/__cp/"+name, "192.0.2.1", "UA", nil); rr.Code != http.StatusNotFound {
				t.Fatalf("template served: %d", rr.Code)
			}
			continue
		}
		served++
		rr := e.do(http.MethodGet, "/__cp/"+name, "192.0.2.1", "UA", nil)
		if rr.Code != http.StatusOK || rr.Body.Len() == 0 {
			t.Fatalf("%s: %d", name, rr.Code)
		}
		etag := rr.Header().Get("ETag")
		if etag == "" || rr.Header().Get("Cache-Control") != "no-cache" {
			t.Fatalf("%s: ETag=%q Cache-Control=%q", name, etag, rr.Header().Get("Cache-Control"))
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+testHost+"/__cp/"+name, nil)
		req.Header.Set("If-None-Match", etag)
		cached := httptest.NewRecorder()
		e.gate.ServeEndpoint(cached, req, "192.0.2.1")
		if cached.Code != http.StatusNotModified || cached.Body.Len() != 0 {
			t.Fatalf("%s: conditional = %d", name, cached.Code)
		}
	}
	if served < 10 {
		t.Fatalf("served only %d assets", served)
	}
}

func TestLicenseNoticeIsServed(t *testing.T) {
	e := newEnv(t, nil)
	rr := e.do(http.MethodGet, "/__cp/"+LicenseName, "192.0.2.1", "UA", nil)
	if rr.Code != http.StatusOK || !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("status = %d, Content-Type = %q", rr.Code, rr.Header().Get("Content-Type"))
	}
	body := rr.Body.String()
	for _, want := range []string{"tevador/hashwx", "74b567a31276a4c5d7cb232a5b7639467f49f961", "GNU LESSER GENERAL PUBLIC LICENSE", "GNU GENERAL PUBLIC LICENSE"} {
		if !strings.Contains(body, want) {
			t.Errorf("license asset lacks %q", want)
		}
	}
	if rr.Header().Get("ETag") == "" {
		t.Fatal("no ETag")
	}
}

func TestAssetContentTypesAndCaching(t *testing.T) {
	e := newEnv(t, nil)
	for name, want := range map[string]string{
		widget.ScriptName: "text/javascript; charset=utf-8",
		widget.StyleName:  "text/css; charset=utf-8",
		WASMName:          "application/wasm",
	} {
		url := e.gate.AssetURL(name)
		if !strings.HasPrefix(url, "/__cp/"+name+"?v=") {
			t.Fatalf("AssetURL(%s) = %q", name, url)
		}
		rr := e.do(http.MethodGet, url, "192.0.2.1", "UA", nil)
		if got := rr.Header().Get("Content-Type"); got != want {
			t.Fatalf("%s Content-Type = %q", name, got)
		}
		if got := rr.Header().Get("Cache-Control"); !strings.Contains(got, "immutable") {
			t.Fatalf("%s versioned Cache-Control = %q", name, got)
		}
		if rr.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s lacks nosniff", name)
		}
	}
	if got := e.do(http.MethodGet, "/__cp/widget.js?v=stale", "192.0.2.1", "UA", nil).Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("stale version Cache-Control = %q", got)
	}
}

func TestAssetMethodsAndUnknown(t *testing.T) {
	e := newEnv(t, nil)
	head := e.do(http.MethodHead, "/__cp/widget.js", "192.0.2.1", "UA", nil)
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("ETag") == "" {
		t.Fatalf("HEAD = %d body %d", head.Code, head.Body.Len())
	}
	post := e.do(http.MethodPost, "/__cp/widget.js", "192.0.2.1", "UA", nil)
	if post.Code != http.StatusMethodNotAllowed || post.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST asset = %d Allow=%q", post.Code, post.Header().Get("Allow"))
	}
	for _, p := range []string{"/__cp/nope.js", "/__cp/", "/__cp/../widget.js", "/__cp/sub/widget.js"} {
		if rr := e.do(http.MethodGet, p, "192.0.2.1", "UA", nil); rr.Code != http.StatusNotFound {
			t.Fatalf("%s = %d", p, rr.Code)
		}
	}
}

func TestNewValidation(t *testing.T) {
	good := func() Config {
		return Config{Core: fakeCore{}, Prefix: "/p/", AllowFor: time.Hour, ReturnStateKey: key(1), CookieKey: key(2),
			ChallengeRateLimit: 1, CookieMaxRequestsPerMinute: 1, CookieMaxIPs: 1}
	}
	if _, err := New(good()); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Config){
		"no core":     func(c *Config) { c.Core = nil },
		"bad prefix":  func(c *Config) { c.Prefix = "p" },
		"no trailing": func(c *Config) { c.Prefix = "/p" },
		"short key":   func(c *Config) { c.CookieKey = key(1)[:8] },
		"zero limit":  func(c *Config) { c.CookieMaxIPs = 0 },
	} {
		cfg := good()
		mod(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSafeReturnPath(t *testing.T) {
	for in, want := range map[string]string{
		"/a/b?x=1": "/a/b?x=1", "/a/../b": "/b", "//evil.com": "/", "https://x": "/", "": "/", "/a/": "/a/",
		"/\\evil.example": "/", "/a\\b": "/", "/a?x=\\y": "/", "/a\nb": "/", "/a?x=\r\n": "/", "/a\x00": "/", "/a\x7f": "/",
	} {
		if got := SafeReturnPath(in); got != want {
			t.Errorf("SafeReturnPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScopeAndTruncateIP(t *testing.T) {
	for host, want := range map[string]string{"Example.COM:8443": "example.com", "example.com": "example.com", "[::1]:443": "::1"} {
		if got := requestHost(&http.Request{Host: host}); got != want {
			t.Errorf("requestHost(%q) = %q, want %q", host, got, want)
		}
	}
	for in, want := range map[string]string{"192.0.2.77": "192.0.2.0/24", "2001:db8:1:2::9": "2001:db8:1::/48", "x": "unbekannt"} {
		if got := truncateIP(in); got != want {
			t.Errorf("truncateIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRequestHints(t *testing.T) {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://x/", nil)
	r.Header.Add("User-Agent", "first")
	r.Header.Add("User-Agent", "second")
	r.Header.Add("Signature-Agent", `a="https://a.example"`)
	r.Header.Add("Signature-Agent", `b="https://b.example"`)
	r.Header.Add("Sec-CH-UA-Platform", `"Linux"`)
	r.Header.Add("Sec-CH-UA-Platform", `"Windows"`)
	got := requestHints(r)
	want := capcore.Hints{
		UserAgent:      "first",
		SignatureAgent: `a="https://a.example", b="https://b.example"`,
		ChUAPlatform:   `"Linux", "Windows"`,
	}
	if got != want {
		t.Fatalf("hints = %+v, want %+v", got, want)
	}
	if empty := requestHints(httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://x/", nil)); empty != (capcore.Hints{}) {
		t.Fatalf("empty hints = %+v", empty)
	}
}
