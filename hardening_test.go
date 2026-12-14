package caddyprotector

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestValidateRejectsInvalidCookieAttributes(t *testing.T) {
	tests := map[string]struct {
		mod  func(*CaddyProtector)
		want string
	}{
		"name mit Semikolon":      {func(bb *CaddyProtector) { bb.CookieName = "a;b" }, "cookie_name"},
		"name mit Leerzeichen":    {func(bb *CaddyProtector) { bb.CookieName = "a b" }, "cookie_name"},
		"name mit Zeilenumbruch":  {func(bb *CaddyProtector) { bb.CookieName = "a\nb" }, "cookie_name"},
		"path mit Semikolon":      {func(bb *CaddyProtector) { bb.CookiePath = "/a;b" }, "cookie_path"},
		"path mit Steuerzeichen":  {func(bb *CaddyProtector) { bb.CookiePath = "/a\x01" }, "cookie_path"},
		"domain mit Semikolon":    {func(bb *CaddyProtector) { bb.CookieDomain = "a.com;x=y" }, "cookie_domain"},
		"domain mit Port":         {func(bb *CaddyProtector) { bb.CookieDomain = "example.com:8080" }, "cookie_domain"},
		"domain mit Leerzeichen":  {func(bb *CaddyProtector) { bb.CookieDomain = "exa mple.com" }, "cookie_domain"},
		"None ohne Secure":        {func(bb *CaddyProtector) { bb.CookieSameSite = "None"; bb.CookieSecure = boolPtr(false) }, "cookie_secure"},
		"None ohne Secure (case)": {func(bb *CaddyProtector) { bb.CookieSameSite = "none"; bb.CookieSecure = boolPtr(false) }, "cookie_secure"},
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
	for name, mod := range map[string]func(*CaddyProtector){
		"domain":          func(bb *CaddyProtector) { bb.CookieDomain = ".example.com" },
		"None mit Secure": func(bb *CaddyProtector) { bb.CookieSameSite = "None"; bb.CookieSecure = boolPtr(true) },
	} {
		bb := newTestProtector(t)
		mod(bb)
		if err := bb.Validate(); err != nil {
			t.Errorf("%s: Validate() error = %v", name, err)
		}
	}
}

func TestValidateDoesNotMutateConfiguration(t *testing.T) {
	bb := &CaddyProtector{
		Secret: testSecret, AllowFor: 1, EndpointPrefix: defaultEndpointPrefix, Difficulty: 40,
		ChallengeRateLimit: 1, CookieMaxRequestsPerMinute: 1, CookieMaxIPs: 1,
		CookieName: "cp", CookiePath: "/", CookieSameSite: "Lax",
		WhitelistCountries: []string{" de "}, CountryURL: "http://localhost/c.mmdb",
		DenyHeaderSubstrings: []HeaderSubstringRule{{Name: "x-bad", Needle: " Bot "}},
		DenyPathPrefixes:     []string{"/Admin"},
	}
	before, err := json.Marshal(bb)
	if err != nil {
		t.Fatal(err)
	}
	if err := bb.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := bb.Validate(); err != nil { // idempotent, no hidden state
		t.Fatal(err)
	}
	if after, _ := json.Marshal(bb); !bytes.Equal(after, before) {
		t.Fatalf("Validate changed the configuration:\n%s\n%s", before, after)
	}
	if bb.returnStateMACKey != nil || bb.compiledPathRules != nil || bb.hasCountryRules {
		t.Fatal("Validate derived keys, rules or country state")
	}
	if err := bb.derive(); err != nil {
		t.Fatal(err)
	}
	if bb.returnStateMACKey == nil || len(bb.compiledPathRules) != 1 || !bb.hasCountryRules ||
		bb.WhitelistCountries[0] != "DE" || bb.DenyHeaderSubstrings[0].Name != "X-Bad" {
		t.Fatalf("derive() did not derive: %+v", bb)
	}
}

func TestPolicyFingerprintCoversSecurityRelevantOptions(t *testing.T) {
	fp := func(mod func(*CaddyProtector)) string {
		bb := newTestProtector(t)
		if mod != nil {
			mod(bb)
		}
		v, err := bb.policyFingerprint()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	base := fp(nil)
	if base != fp(nil) || len(base) != 16 {
		t.Fatalf("fingerprint not stable or wrong length: %q", base)
	}
	for name, mod := range map[string]func(*CaddyProtector){
		"difficulty":               func(bb *CaddyProtector) { bb.Difficulty++ },
		"block_automated_browsers": func(bb *CaddyProtector) { bb.BlockAutomatedBrowsers = true },
		"block_agents":             func(bb *CaddyProtector) { bb.BlockAgents = "all" },
		"block_automated_behavior": func(bb *CaddyProtector) { bb.BlockAutomatedBehavior = true },
		"endpoint_prefix":          func(bb *CaddyProtector) { bb.EndpointPrefix = "/other/" },
		"cookie_name":              func(bb *CaddyProtector) { bb.CookieName = "other" },
		"cookie_path":              func(bb *CaddyProtector) { bb.CookiePath = "/x" },
		"cookie_domain":            func(bb *CaddyProtector) { bb.CookieDomain = "example.com" },
	} {
		if fp(mod) == base {
			t.Errorf("%s does not change the policy fingerprint", name)
		}
	}
	// The default and the explicit default of block_agents are one policy.
	if fp(func(bb *CaddyProtector) { bb.BlockAgents = "identified" }) != base {
		t.Error("block_agents default differs from explicit identified")
	}
}

// serve runs one request through bb and reports whether it reached upstream.
func serve(t *testing.T, bb *CaddyProtector, req *http.Request) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	reached := false
	rr := httptest.NewRecorder()
	err := bb.ServeHTTP(rr, req, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
		reached = true
		return nil
	}))
	if err != nil {
		t.Fatalf("ServeHTTP() error = %v", err)
	}
	return rr, reached
}

func TestHandlersWithDifferentPolicyRejectEachOthersCookieAndToken(t *testing.T) {
	a := newTestProtector(t)
	b := newTestProtector(t)
	b.Difficulty = 41 // same secret and host, other policy
	if err := b.buildGate(zeroHasher{}, gateOptions{noInstrumentation: true}); err != nil {
		t.Fatal(err)
	}
	cookies := grantCookie(t, a, "192.0.2.1", "UA", "/")
	if len(cookies) == 0 {
		t.Fatal("no cookie")
	}
	withCookie := func() *http.Request {
		req := newChallengeRequest(http.MethodGet, "http://example.com/protected", "192.0.2.1", "UA")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		return req
	}
	if _, reached := serve(t, a, withCookie()); !reached {
		t.Fatal("own cookie rejected")
	}
	if rr, reached := serve(t, b, withCookie()); reached || rr.Header().Get("X-Bot-Barrier") != "challenge" {
		t.Fatal("cookie of a handler with another policy was accepted")
	}

	// A challenge of a is not redeemable at b.
	post := func(bb *CaddyProtector, name string, body []byte) *httptest.ResponseRecorder {
		req := newChallengeRequest(http.MethodPost, "http://example.com"+bb.EndpointPrefix+name, "192.0.2.2", "UA")
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rr, _ := serve(t, bb, req)
		return rr
	}
	var ch struct {
		Token      string `json:"token"`
		Challenges []any  `json:"challenges"`
	}
	if err := json.Unmarshal(post(a, "challenge", []byte(`{}`)).Body.Bytes(), &ch); err != nil {
		t.Fatal(err)
	}
	state, err := a.gate.NewReturnState("/")
	if err != nil {
		t.Fatal(err)
	}
	sols := strings.TrimSuffix(strings.Repeat(`{"nonce":"0"},`, len(ch.Challenges)), ",")
	body := []byte(`{"token":"` + ch.Token + `","solutions":[` + sols + `],"state":"` + state + `"}`)
	if rr := post(b, "redeem", body); rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "scope_mismatch") {
		t.Fatalf("redeem at other policy: %d %s", rr.Code, rr.Body)
	}
	if rr := post(a, "redeem", body); rr.Code != http.StatusOK {
		t.Fatalf("redeem at own policy: %d %s", rr.Code, rr.Body)
	}
}

func TestEndpointsReachableAfterHandlePathStripsPrefix(t *testing.T) {
	bb := newTestProtector(t)
	req := newChallengeRequest(http.MethodPost, "http://example.com/challenge", "192.0.2.1", "UA")
	req.Body = io.NopCloser(strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	repl := req.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	repl.Set("http.request.orig_uri", "/app"+defaultEndpointPrefix[:len(defaultEndpointPrefix)-1]+"/challenge") // not an endpoint
	if rr, reached := serve(t, bb, req); reached || rr.Code == http.StatusOK && strings.Contains(rr.Body.String(), `"token"`) {
		t.Fatal("request outside the endpoint prefix was treated as endpoint")
	}

	req = newChallengeRequest(http.MethodPost, "http://example.com/challenge", "192.0.2.1", "UA")
	req.Body = io.NopCloser(strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	repl = req.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	repl.Set("http.request.orig_uri", defaultEndpointPrefix+"challenge?x=1")
	rr, reached := serve(t, bb, req)
	if reached || rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"token"`) {
		t.Fatalf("endpoint behind handle_path: reached=%v status=%d %s", reached, rr.Code, rr.Body)
	}
}

func TestChallengeTemplateReceivesLicenseURL(t *testing.T) {
	bb := newTestProtector(t)
	path := filepath.Join(t.TempDir(), "t.html")
	if err := os.WriteFile(path, []byte(`{{.LicenseURL}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bb.TemplatePath = path
	rr, _ := serve(t, bb, newChallengeRequest(http.MethodGet, "http://example.com/", "192.0.2.1", "UA"))
	if got := rr.Body.String(); !strings.HasPrefix(got, defaultEndpointPrefix+"hashwx.LICENSE.txt?v=") {
		t.Fatalf("LicenseURL = %q", got)
	}
}
