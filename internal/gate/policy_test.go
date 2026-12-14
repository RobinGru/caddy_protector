package gate

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap/zaptest"

	"github.com/RobinGru/caddy_protector/v2/internal/capcore"
)

func TestChallengeFromOtherPolicyIsRejected(t *testing.T) {
	a := newEnv(t, func(c *Config) { c.Policy = "policy-a" })
	b := newEnv(t, func(c *Config) { c.Policy = "policy-b" })
	body := a.redeemBody(t, a.state(t, "/"))
	rr := b.do(http.MethodPost, "/__cp/redeem", "192.0.2.1", "UA", body)
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), capcore.ReasonScopeMismatch) {
		t.Fatalf("other policy: %d %s", rr.Code, rr.Body)
	}
	// The same policy accepts it.
	a2 := newEnv(t, func(c *Config) { c.Policy = "policy-a" })
	if rr := a2.do(http.MethodPost, "/__cp/redeem", "192.0.2.1", "UA", body); rr.Code != http.StatusOK {
		t.Fatalf("same policy: %d %s", rr.Code, rr.Body)
	}
}

func TestCookieFromOtherPolicyIsRejected(t *testing.T) {
	a := newEnv(t, func(c *Config) { c.Policy = "policy-a" })
	b := newEnv(t, func(c *Config) { c.Policy = "policy-b" })
	same := newEnv(t, func(c *Config) { c.Policy = "policy-a" })
	rr := issueCookie(t, a, "UA")
	if !same.gate.CheckCookie(cookieRequest(rr, "UA"), "192.0.2.1") {
		t.Fatal("cookie rejected by a handler with the same policy")
	}
	if b.gate.CheckCookie(cookieRequest(rr, "UA"), "192.0.2.1") {
		t.Fatal("cookie accepted by a handler with another policy")
	}
}

func TestCookieDomainBindsCookieToDomainNotHost(t *testing.T) {
	withDomain := newEnv(t, func(c *Config) { c.Cookie.Domain = ".Example.com" })
	issue := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://a.example.com/", nil)
	issue.Header.Set("User-Agent", "UA")
	rr := httptest.NewRecorder()
	if err := withDomain.gate.writeCookie(rr, issue, withDomain.clock.now()); err != nil {
		t.Fatal(err)
	}
	at := func(g *Gate, host string) bool {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+"/x", nil)
		req.Header.Set("User-Agent", "UA")
		for _, c := range rr.Result().Cookies() {
			req.AddCookie(c)
		}
		return g.CheckCookie(req, "192.0.2.1")
	}
	if !at(withDomain.gate, "a.example.com") || !at(withDomain.gate, "B.Example.com:8443") {
		t.Fatal("cookie with cookie_domain is not valid on the hosts of the domain")
	}
	// Without a cookie domain the cookie stays bound to its host.
	plain := newEnv(t, nil)
	rr = httptest.NewRecorder()
	if err := plain.gate.writeCookie(rr, issue, plain.clock.now()); err != nil {
		t.Fatal(err)
	}
	if at(plain.gate, "b.example.com") || !at(plain.gate, "a.example.com") {
		t.Fatal("cookie without cookie_domain must be bound to the request host")
	}
}

type failingBody struct{ t *testing.T }

func (b failingBody) Read([]byte) (int, error) {
	b.t.Error("challenge request body was read")
	return 0, context.Canceled
}

func TestChallengeDoesNotReadBody(t *testing.T) {
	e := newEnv(t, nil)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+testHost+"/__cp/challenge", failingBody{t})
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	e.gate.ServeEndpoint(rr, req, "192.0.2.1")
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
}

func TestRedeemRejectsTooManySolutionsWithBoundedMemory(t *testing.T) {
	e := newEnv(t, nil)
	body := []byte(`{"token":"t","state":"s","solutions":[` + strings.Repeat("{},", 85000) + `{}]}`)
	rr := e.do(http.MethodPost, "/__cp/redeem", "192.0.2.1", "UA", body)
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), capcore.ReasonInvalidSolutions) {
		t.Fatalf("too many solutions: %d %s", rr.Code, rr.Body)
	}
}

type tableHasher map[string]uint64

func (h tableHasher) Hash(_ context.Context, seed [32]byte, nonce uint64) (uint64, error) {
	return h[hex.EncodeToString(seed[:])+":"+strconv.FormatUint(nonce, 10)], nil
}

// fixedScopeCore redeems for the scope the recorded fixtures were minted for;
// the gate's own scope (host and policy) is irrelevant for what is tested here.
type fixedScopeCore struct {
	*capcore.Server
	scope string
}

func (c fixedScopeCore) Redeem(ctx context.Context, _ string, req capcore.RedeemRequest, now time.Time) capcore.Result {
	return c.Server.Redeem(ctx, c.scope, req, now)
}

// TestRedeemWithBrowserSolvedInstrumentationFixtures drives the production
// redeem path (instrumentation, behavior and agent verdicts, cookie) with
// challenges solved in real browsers and recorded by capcore's fixtures.
func TestRedeemWithBrowserSolvedInstrumentationFixtures(t *testing.T) {
	data, err := os.ReadFile("../capcore/testdata/instr-browser-fixtures.json")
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
			Name      string            `json:"name"`
			Block     bool              `json:"block"`
			Headers   map[string]string `json:"headers"`
			NowMs     int64             `json:"nowMs"`
			Token     string            `json:"token"`
			Solutions json.RawMessage   `json:"solutions"`
			Hashes    []struct{ Seed, Nonce, Hash string }
			Original  struct {
				Success bool   `json:"success"`
				Reason  string `json:"reason"`
			} `json:"original"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	cases := map[string]int{ // fixture name -> expected status
		"chromium-1":                         http.StatusOK,
		"firefox-1":                          http.StatusOK,
		"behavior-chromium-human-b1-ag1":     http.StatusOK,
		"behavior-firefox-human-b1-ag1":      http.StatusOK,
		"chromium-block-1":                   http.StatusForbidden, // instr_automated_browser
		"behavior-chromium-direct-b1-ag1":    http.StatusForbidden, // behavior_automated
		"behavior-chromium-idle-ag1-chatgpt": http.StatusForbidden, // behavior_agent
	}
	seen := 0
	for _, fx := range file.Fixtures {
		wantStatus, ok := cases[fx.Name]
		if !ok {
			continue
		}
		seen++
		t.Run(fx.Name, func(t *testing.T) {
			hasher := tableHasher{}
			for _, h := range fx.Hashes {
				v, err := strconv.ParseUint(h.Hash, 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				hasher[h.Seed+":"+h.Nonce] = v
			}
			srv, err := capcore.New(capcore.Config{
				Secret: []byte(file.Secret), Difficulty: file.Difficulty, Count: file.Count, NoncesPerHash: file.NoncesPerHash,
				Instrumentation: true, BlockAutomatedBrowsers: fx.Block,
				BehaviorReplay: capcore.NewMemoryNonceStore(10),
			}, hasher, capcore.NewMemoryNonceStore(10))
			if err != nil {
				t.Fatal(err)
			}
			e := newEnv(t, func(c *Config) {
				c.Core = fixedScopeCore{srv, file.Scope}
				c.Now = func() time.Time { return time.UnixMilli(fx.NowMs) }
				c.Logger = zaptest.NewLogger(t)
			})
			state := e.state(t, "/after")
			body, err := json.Marshal(map[string]any{"token": fx.Token, "solutions": fx.Solutions, "state": state})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+testHost+"/__cp/redeem", strings.NewReader(string(body)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("User-Agent", fx.Headers["user-agent"])
			if v := fx.Headers["signature-agent"]; v != "" {
				req.Header.Set("Signature-Agent", v)
			}
			if v := fx.Headers["sec-ch-ua-platform"]; v != "" {
				req.Header.Set("Sec-CH-UA-Platform", v)
			}
			rr := httptest.NewRecorder()
			e.gate.ServeEndpoint(rr, req, "192.0.2.1")
			if rr.Code != wantStatus {
				t.Fatalf("status = %d, want %d: %s", rr.Code, wantStatus, rr.Body)
			}
			cookies := rr.Result().Cookies()
			if wantStatus == http.StatusOK {
				if len(cookies) != 1 || !strings.Contains(rr.Body.String(), `"returnTo":"/after"`) {
					t.Fatalf("no cookie/returnTo: %v %s", cookies, rr.Body)
				}
			} else {
				if len(cookies) != 0 || !strings.Contains(rr.Body.String(), fx.Original.Reason) {
					t.Fatalf("rejection leaked cookie or wrong reason (%q): %v %s", fx.Original.Reason, cookies, rr.Body)
				}
			}
		})
	}
	if seen != len(cases) {
		t.Fatalf("found %d of %d fixtures", seen, len(cases))
	}
}
