package caddyprotector

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestValidateRejectsInvalidSecret(t *testing.T) {
	for name, secret := range map[string]string{
		"leer":                   "",
		"zu kurz":                "kurz",
		"führendes Leerzeichen":  " " + testSecret,
		"abschließender Umbruch": testSecret + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			bb := newTestProtector(t)
			bb.Secret = secret
			if err := bb.Validate(); err == nil || !strings.Contains(err.Error(), "secret") {
				t.Fatalf("Validate() error = %v", err)
			}
		})
	}
}

func TestValidateRejectsInvalidNumericAndPrefixOptions(t *testing.T) {
	tests := map[string]struct {
		mod  func(*CaddyProtector)
		want string
	}{
		"prefix ohne Anfangs-Slash": {func(bb *CaddyProtector) { bb.EndpointPrefix = "cp/" }, "endpoint_prefix"},
		"prefix ohne End-Slash":     {func(bb *CaddyProtector) { bb.EndpointPrefix = "/cp" }, "endpoint_prefix"},
		"prefix nur Slash":          {func(bb *CaddyProtector) { bb.EndpointPrefix = "/" }, "endpoint_prefix"},
		"difficulty 0":              {func(bb *CaddyProtector) { bb.Difficulty = 0 }, "difficulty"},
		"difficulty zu groß":        {func(bb *CaddyProtector) { bb.Difficulty = maxDifficulty + 1 }, "difficulty"},
		"challenge_rate_limit":      {func(bb *CaddyProtector) { bb.ChallengeRateLimit = -1 }, "challenge_rate_limit"},
		"cookie requests":           {func(bb *CaddyProtector) { bb.CookieMaxRequestsPerMinute = -1 }, "cookie_max_requests_per_minute"},
		"cookie ips":                {func(bb *CaddyProtector) { bb.CookieMaxIPs = -1 }, "cookie_max_ips"},
		"cookie_same_site":          {func(bb *CaddyProtector) { bb.CookieSameSite = "kaputt" }, "cookie_same_site"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			bb := newTestProtector(t)
			tt.mod(bb)
			if err := bb.Validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestValidateAllowsLoopbackHTTPURLsForDevelopment(t *testing.T) {
	bb := newTestProtector(t)
	bb.WhitelistURL = "http://localhost:8081/allow.txt"
	bb.BlacklistURL = "http://[::1]:8082/block.txt"
	bb.CountryURL = "http://localhost:8083/country.mmdb"
	bb.WhitelistCountries = []string{"DE"}
	if err := bb.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestValidateDerivesDistinctKeys(t *testing.T) {
	bb := newTestProtector(t)
	keys := map[string]bool{}
	for _, k := range [][]byte{bb.returnStateMACKey, bb.cookieMACKey, bb.challengeKey} {
		if len(k) != 32 || keys[string(k)] {
			t.Fatalf("Schlüssel ungültig oder nicht verschieden: %x", k)
		}
		keys[string(k)] = true
	}
}

func okNext(t *testing.T) (caddyhttp.Handler, *bool) {
	t.Helper()
	called := false
	return caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		called = true
		w.WriteHeader(http.StatusNoContent)
		return nil
	}), &called
}

func TestBuiltInFlowGrantsAccessViaCookie(t *testing.T) {
	bb := newTestProtector(t)
	cookies := grantCookie(t, bb, "192.0.2.1", "UA", "/protected?x=1")
	if len(cookies) != 1 || cookies[0].Name != defaultCookieName {
		t.Fatalf("Cookies = %v", cookies)
	}

	req := newChallengeRequest(http.MethodGet, "http://example.com/protected", "192.0.2.1", "UA")
	req.AddCookie(cookies[0])
	next, called := okNext(t)
	rr := httptest.NewRecorder()
	if err := bb.ServeHTTP(rr, req, next); err != nil || !*called {
		t.Fatalf("ServeHTTP() error = %v, called = %v", err, *called)
	}

	other := newChallengeRequest(http.MethodGet, "http://example.com/protected", "192.0.2.1", "Anderer-Browser")
	other.AddCookie(cookies[0])
	rr = httptest.NewRecorder()
	if err := bb.ServeHTTP(rr, other, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
		t.Fatal("Cookie mit falschem User-Agent darf nicht freigeben")
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	if rr.Header().Get("X-Bot-Barrier") != "challenge" {
		t.Fatalf("Challenge-Seite erwartet, Status %d", rr.Code)
	}
}

func TestEndpointsServeAssetsAndAreSubjectToBlacklist(t *testing.T) {
	bb := newTestProtector(t)
	next, _ := okNext(t)
	rr := httptest.NewRecorder()
	req := newChallengeRequest(http.MethodGet, "http://example.com"+bb.gate.AssetURL("hashwx.wasm"), "192.0.2.1", "UA")
	if err := bb.ServeHTTP(rr, req, next); err != nil || rr.Code != http.StatusOK || rr.Header().Get("Content-Type") != "application/wasm" {
		t.Fatalf("Asset: error = %v, status = %d, type = %q", err, rr.Code, rr.Header().Get("Content-Type"))
	}

	bb.blacklist.Store(&ipAllowlist{exactIPs: map[netip.Addr]struct{}{netip.MustParseAddr("192.0.2.9"): {}}})
	for _, name := range []string{"challenge", "widget.js"} {
		blocked := newHijackableResponseWriter()
		req := newChallengeRequest(http.MethodPost, "http://example.com"+bb.EndpointPrefix+name, "192.0.2.9", "UA")
		func() {
			defer func() { _ = recover() }()
			_ = bb.ServeHTTP(blocked, req, next)
		}()
		if !blocked.conn.closed {
			t.Fatalf("%s: gesperrter Client darf keine Antwort erhalten", name)
		}
	}
}

func TestDenyRulesApplyToEndpoints(t *testing.T) {
	bb := newTestProtector(t)
	bb.DenyHeaderSubstrings = []HeaderSubstringRule{{Name: "User-Agent", Needle: "badbot"}}
	if err := bb.Validate(); err != nil {
		t.Fatal(err)
	}
	req := newChallengeRequest(http.MethodPost, "http://example.com"+bb.EndpointPrefix+"challenge", "192.0.2.1", "badbot/1.0")
	rr := newHijackableResponseWriter()
	next, _ := okNext(t)
	if err := bb.ServeHTTP(rr, req, next); err != nil || !rr.conn.closed {
		t.Fatalf("ServeHTTP() error = %v, closed = %v", err, rr.conn.closed)
	}
}

func TestChallengePageCSPHasNoThirdPartyOrUnsafeSources(t *testing.T) {
	bb := newTestProtector(t)
	req := newChallengeRequest(http.MethodGet, "http://example.com/protected", "192.0.2.1", "UA")
	rr := httptest.NewRecorder()
	next, _ := okNext(t)
	if err := bb.ServeHTTP(rr, req, next); err != nil {
		t.Fatal(err)
	}
	csp := rr.Header().Get("Content-Security-Policy")
	for _, bad := range []string{"jsdelivr", "'unsafe-eval'", "'unsafe-inline'", "http:", "https:"} {
		if strings.Contains(csp, bad) {
			t.Fatalf("CSP enthält %q: %s", bad, csp)
		}
	}
	for _, want := range []string{"default-src 'none'", "'wasm-unsafe-eval'", "worker-src 'self' blob:", "connect-src 'self'", "object-src 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("CSP ohne %q: %s", want, csp)
		}
	}
	nonce := strings.TrimPrefix(strings.Fields(strings.Split(csp, "script-src ")[1])[0], "'nonce-")
	nonce = strings.TrimSuffix(nonce, "'")
	body := rr.Body.String()
	for _, want := range []string{`nonce="` + nonce + `"`, `"endpoint":"/__caddy_protector/"`, "/__caddy_protector/widget.js?v=", "/__caddy_protector/hashwx.wasm?v="} {
		if !strings.Contains(body, want) {
			t.Fatalf("Challenge-Seite ohne %q: %s", want, body)
		}
	}
}

func TestDisabledCSPStillRendersPage(t *testing.T) {
	bb := newTestProtector(t)
	bb.DisableCSPHeader = true
	req := newChallengeRequest(http.MethodGet, "http://example.com/protected", "192.0.2.1", "UA")
	rr := httptest.NewRecorder()
	next, _ := okNext(t)
	if err := bb.ServeHTTP(rr, req, next); err != nil || rr.Header().Get("Content-Security-Policy") != "" || rr.Code != http.StatusOK {
		t.Fatalf("error = %v, CSP = %q, Status = %d", err, rr.Header().Get("Content-Security-Policy"), rr.Code)
	}
}

func TestProvisionCreatesPoolAndCleanupClosesIt(t *testing.T) {
	ctx, err := caddy.ProvisionContext(&caddy.Config{})
	if err != nil {
		t.Fatalf("ProvisionContext() error = %v", err)
	}
	bb := newTestProtector(t)
	if err := bb.Provision(ctx); err != nil {
		t.Fatalf("Provision() error = %v", err)
	}
	if bb.hashPool == nil || bb.gate == nil {
		t.Fatal("Pool oder Gate fehlt nach Provision")
	}
	rr := httptest.NewRecorder()
	req := newChallengeRequest(http.MethodPost, "http://example.com"+bb.EndpointPrefix+"challenge", "192.0.2.1", "UA")
	req.Header.Set("Content-Type", "application/json")
	next, _ := okNext(t)
	if err := bb.ServeHTTP(rr, req, next); err != nil || rr.Code != http.StatusOK {
		t.Fatalf("challenge: error = %v, status = %d", err, rr.Code)
	}
	if err := bb.Cleanup(); err != nil {
		t.Fatalf("Cleanup() error = %v", err)
	}
	if bb.hashPool != nil {
		t.Fatal("Pool nach Cleanup noch gesetzt")
	}
}
