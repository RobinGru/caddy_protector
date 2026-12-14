package caddyprotector

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

func TestUnmarshalCaddyfileParsesConfiguration(t *testing.T) {
	input := `
caddy_protector {
    allow_for 1800
    secret 0123456789abcdef0123456789abcdef-secret
    endpoint_prefix /__cp/
    difficulty 123456
    challenge_rate_limit 12
    cookie_max_requests_per_minute 300
    cookie_max_ips 4
    bypass_api_key 0123456789abcdef0123456789abcdef
    cookie_name protector
    cookie_path /foo
    cookie_domain example.com
    cookie_secure false
    cookie_http_only false
    cookie_same_site Strict
    deny_path_prefix /wp-admin
    deny_path_prefix /.git
    deny_query_substring "union select"
    deny_header_substring User-Agent sqlmap
    whitelist_ip 66.249.64.0/19
    whitelist_file /etc/caddy/goodbots.ips
    whitelist_url https://example.com/goodbots.ips
    whitelist_refresh 720
    whitelist_country DE AT NL
    blacklist_ip 203.0.113.0/24
    blacklist_file /etc/caddy/badbots.ips
    blacklist_url https://example.com/badbots.ips
    blacklist_refresh 60
    blacklist_country RU CN
    country_url https://example.com/GeoLite2-Country.mmdb
    country_url_refresh 2880
    disable_csp_header
}
`

	var bb CaddyProtector
	if err := bb.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err != nil {
		t.Fatalf("UnmarshalCaddyfile() error = %v", err)
	}

	if bb.Secret != "0123456789abcdef0123456789abcdef-secret" || bb.EndpointPrefix != "/__cp/" || bb.Difficulty != 123456 {
		t.Fatalf("Challenge config = %q %q %d", bb.Secret, bb.EndpointPrefix, bb.Difficulty)
	}
	if bb.ChallengeRateLimit != 12 || bb.CookieMaxRequestsPerMinute != 300 || bb.CookieMaxIPs != 4 {
		t.Fatalf("Limits = %d %d %d", bb.ChallengeRateLimit, bb.CookieMaxRequestsPerMinute, bb.CookieMaxIPs)
	}
	if bb.BypassAPIKey != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("BypassAPIKey = %q", bb.BypassAPIKey)
	}
	if bb.CookieName != "protector" || bb.CookiePath != "/foo" || bb.CookieDomain != "example.com" {
		t.Fatalf("Cookie config = %q %q %q", bb.CookieName, bb.CookiePath, bb.CookieDomain)
	}
	if bb.CookieSecure == nil || *bb.CookieSecure {
		t.Fatal("CookieSecure sollte false sein")
	}
	if bb.CookieHTTPOnly == nil || *bb.CookieHTTPOnly {
		t.Fatal("CookieHTTPOnly sollte false sein")
	}
	if bb.CookieSameSite != "Strict" {
		t.Fatalf("CookieSameSite = %q", bb.CookieSameSite)
	}
	if got := strings.Join(bb.DenyPathPrefixes, ","); got != "/wp-admin,/.git" {
		t.Fatalf("DenyPathPrefixes = %q", got)
	}
	if got := strings.Join(bb.DenyQuerySubstrings, ","); got != "union select" {
		t.Fatalf("DenyQuerySubstrings = %q", got)
	}
	if len(bb.DenyHeaderSubstrings) != 1 || bb.DenyHeaderSubstrings[0].Name != "User-Agent" {
		t.Fatalf("DenyHeaderSubstrings = %#v", bb.DenyHeaderSubstrings)
	}
	if bb.WhitelistRefresh != caddy.Duration(12*time.Hour) {
		t.Fatalf("WhitelistRefresh = %v", time.Duration(bb.WhitelistRefresh))
	}
	if bb.BlacklistRefresh != caddy.Duration(time.Hour) {
		t.Fatalf("BlacklistRefresh = %v", time.Duration(bb.BlacklistRefresh))
	}
	if bb.CountryRefresh != caddy.Duration(48*time.Hour) {
		t.Fatalf("CountryRefresh = %v", time.Duration(bb.CountryRefresh))
	}
	if bb.AllowFor != caddy.Duration(defaultAllowFor) {
		t.Fatalf("AllowFor = %v", time.Duration(bb.AllowFor))
	}
	if !bb.DisableCSPHeader {
		t.Fatal("DisableCSPHeader sollte true sein")
	}
}

func TestUnmarshalCaddyfileRejectsBadAllowFor(t *testing.T) {
	input := `
caddy_protector {
    allow_for kaputt
}
`
	var bb CaddyProtector
	err := bb.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input))
	if err == nil || !strings.Contains(err.Error(), "allow_for-Dauer") {
		t.Fatalf("Fehler = %v", err)
	}
}

func TestUnmarshalCaddyfileRejectsBadDenyHeaderSubstringArgCount(t *testing.T) {
	input := `
caddy_protector {
    deny_header_substring User-Agent
}
`
	var bb CaddyProtector
	err := bb.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input))
	if err == nil || !strings.Contains(err.Error(), "genau 2 Argumente") {
		t.Fatalf("Fehler = %v", err)
	}
}

func TestUnmarshalCaddyfileAcceptsExplicitMinutesSuffix(t *testing.T) {
	input := `
caddy_protector {
    allow_for 1800m
    whitelist_refresh 60m
    blacklist_refresh 120m
    country_url_refresh 180m
    secret 0123456789abcdef0123456789abcdef-secret
}
`
	var bb CaddyProtector
	if err := bb.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err != nil {
		t.Fatalf("UnmarshalCaddyfile() error = %v", err)
	}
	if bb.AllowFor != caddy.Duration(defaultAllowFor) {
		t.Fatalf("AllowFor = %v", time.Duration(bb.AllowFor))
	}
	if bb.WhitelistRefresh != caddy.Duration(time.Hour) {
		t.Fatalf("WhitelistRefresh = %v", time.Duration(bb.WhitelistRefresh))
	}
	if bb.BlacklistRefresh != caddy.Duration(2*time.Hour) {
		t.Fatalf("BlacklistRefresh = %v", time.Duration(bb.BlacklistRefresh))
	}
	if bb.CountryRefresh != caddy.Duration(3*time.Hour) {
		t.Fatalf("CountryRefresh = %v", time.Duration(bb.CountryRefresh))
	}
}

func TestUnmarshalCaddyfileRejectsSecondDurations(t *testing.T) {
	tests := []string{"allow_for", "whitelist_refresh", "blacklist_refresh", "country_url_refresh"}
	for _, option := range tests {
		t.Run(option, func(t *testing.T) {
			input := "caddy_protector {\n\t" + option + " 30s\n}\n"
			var bb CaddyProtector
			err := bb.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input))
			if err == nil || !strings.Contains(err.Error(), "Minuten") {
				t.Fatalf("Fehler = %v", err)
			}
		})
	}
}

func TestUnmarshalCaddyfileRejectsUnexpectedArgumentCount(t *testing.T) {
	tests := []string{
		"caddy_protector {\n\tsecret\n}\n",
		"caddy_protector {\n\tdifficulty\n}\n",
		"caddy_protector {\n\tbypass_api_key\n}\n",
		"caddy_protector {\n\tbypass_api_key first second\n}\n",
		"caddy_protector {\n\tdisable_csp_header true\n}\n",
	}
	for _, input := range tests {
		var bb CaddyProtector
		if err := bb.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err == nil {
			t.Fatal("erwarteter Argumentfehler fehlt")
		}
	}
}

func TestUnmarshalCaddyfileRejectsUnknownOption(t *testing.T) {
	input := "caddy_protector {\n\tunknown_option value\n}\n"
	var bb CaddyProtector
	err := bb.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input))
	if err == nil || !strings.Contains(err.Error(), "unbekannte Option") {
		t.Fatalf("Fehler = %v", err)
	}
}

func TestCaddyfileAdapterAcceptsImportedSnippet(t *testing.T) {
	t.Setenv("CADDY_PROTECTOR_API_KEY", "0123456789abcdef0123456789abcdef")
	t.Setenv("CADDY_PROTECTOR_SECRET", "fedcba9876543210fedcba9876543210-secret")
	input := `
(common_protector) {
    caddy_protector {
        allow_for 20
        secret {$CADDY_PROTECTOR_SECRET}
        bypass_api_key {$CADDY_PROTECTOR_API_KEY}
        endpoint_prefix /__caddy_protector/
        whitelist_country AT BE DE NL US
        whitelist_url https://raw.githubusercontent.com/AnTheMaker/GoodBots/main/all.ips
        whitelist_refresh 1440
        blacklist_url https://raw.githubusercontent.com/fabriziosalmi/caddy-waf/refs/heads/main/ip_blacklist.txt
        blacklist_refresh 1440
        country_url https://git.io/GeoLite2-Country.mmdb
        country_url_refresh 2880
    }
}

example.com {
    import common_protector
    respond "ok"
}
`
	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	adapted, _, err := adapter.Adapt([]byte(input), map[string]any{"filename": "Caddyfile"})
	if err != nil {
		t.Fatalf("Adapt() error = %v", err)
	}
	if !strings.Contains(string(adapted), `"bypass_api_key":"0123456789abcdef0123456789abcdef"`) {
		t.Fatal("adapted JSON is missing the API key from the environment")
	}
	if !strings.Contains(string(adapted), `"secret":"fedcba9876543210fedcba9876543210-secret"`) {
		t.Fatal("adapted JSON is missing the secret from the environment")
	}
}

func TestUnmarshalCaddyfileRejectsRemovedCapOptionsAndBadNumbers(t *testing.T) {
	for _, option := range []string{"cap_api_url x", "cap_site_key x", "cap_secret_key x", "verify_path /v"} {
		var bb CaddyProtector
		err := bb.UnmarshalCaddyfile(caddyfile.NewTestDispenser("caddy_protector {\n\t" + option + "\n}\n"))
		if err == nil || !strings.Contains(err.Error(), "unbekannte Option") {
			t.Fatalf("%s: Fehler = %v", option, err)
		}
	}
	for _, option := range []string{"difficulty abc", "difficulty -1", "challenge_rate_limit x", "cookie_max_ips 1.5", "cookie_max_requests_per_minute x"} {
		var bb CaddyProtector
		err := bb.UnmarshalCaddyfile(caddyfile.NewTestDispenser("caddy_protector {\n\t" + option + "\n}\n"))
		if err == nil || !strings.Contains(err.Error(), "ungültiger") {
			t.Fatalf("%s: Fehler = %v", option, err)
		}
	}
}

func TestParseMinutesDurationRejectsOverflow(t *testing.T) {
	maxMinutes := math.MaxInt64 / int64(time.Minute)
	largest, err := parseMinutesDuration(strconv.FormatInt(maxMinutes, 10))
	if err != nil || largest != time.Duration(maxMinutes)*time.Minute {
		t.Fatalf("größte darstellbare Minutendauer = %v, Fehler = %v", largest, err)
	}
	for _, minutes := range []int64{maxMinutes + 1, math.MaxInt64} {
		if _, err := parseMinutesDuration(strconv.FormatInt(minutes, 10) + "m"); err == nil {
			t.Fatalf("zu große Minutendauer %d wurde akzeptiert", minutes)
		}
	}
}

func TestBlockAutomatedBrowsersDirective(t *testing.T) {
	tests := []struct {
		input string
		want  bool
		bad   bool
	}{
		{"caddy_protector {\n\tblock_automated_browsers\n}\n", true, false},
		{"caddy_protector {\n\tblock_automated_browsers true\n}\n", true, false},
		{"caddy_protector {\n\tblock_automated_browsers false\n}\n", false, false},
		{"caddy_protector {\n\t}\n", false, false},
		{"caddy_protector {\n\tblock_automated_browsers maybe\n}\n", false, true},
		{"caddy_protector {\n\tblock_automated_browsers true false\n}\n", false, true},
	}
	for _, tt := range tests {
		var bb CaddyProtector
		err := bb.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tt.input))
		if tt.bad {
			if err == nil {
				t.Fatalf("%q: expected error", tt.input)
			}
			continue
		}
		if err != nil || bb.BlockAutomatedBrowsers != tt.want {
			t.Fatalf("%q: got %v, err %v", tt.input, bb.BlockAutomatedBrowsers, err)
		}
	}
	var bb CaddyProtector
	if err := json.Unmarshal([]byte(`{"block_automated_browsers":true}`), &bb); err != nil || !bb.BlockAutomatedBrowsers {
		t.Fatalf("JSON: %v %v", bb.BlockAutomatedBrowsers, err)
	}
}

func TestBlockAgentsAndBehaviorDirectives(t *testing.T) {
	parse := func(input string) (*CaddyProtector, error) {
		bb := &CaddyProtector{}
		return bb, bb.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input))
	}
	for _, tt := range []struct {
		input    string
		agents   string
		behavior bool
		err      bool
	}{
		{"caddy_protector {\n\tblock_agents none\n}\n", "none", false, false},
		{"caddy_protector {\n\tblock_agents all\n\tblock_automated_behavior\n}\n", "all", true, false},
		{"caddy_protector {\n\tblock_automated_behavior false\n}\n", "", false, false},
		{"caddy_protector {\n\tblock_automated_behavior true\n}\n", "", true, false},
		{"caddy_protector {\n\tblock_automated_behavior maybe\n}\n", "", false, true},
		{"caddy_protector {\n\tblock_automated_behavior true false\n}\n", "", false, true},
		{"caddy_protector {\n\tblock_agents\n}\n", "", false, true},
		{"caddy_protector {\n\tblock_agents none all\n}\n", "", false, true},
	} {
		bb, err := parse(tt.input)
		if (err != nil) != tt.err || (err == nil && (bb.BlockAgents != tt.agents || bb.BlockAutomatedBehavior != tt.behavior)) {
			t.Fatalf("%q: %q %v, err %v", tt.input, bb.BlockAgents, bb.BlockAutomatedBehavior, err)
		}
	}

	var bb CaddyProtector
	if err := json.Unmarshal([]byte(`{"block_agents":"all","block_automated_behavior":true}`), &bb); err != nil ||
		bb.BlockAgents != "all" || !bb.BlockAutomatedBehavior {
		t.Fatalf("JSON: %q %v, err %v", bb.BlockAgents, bb.BlockAutomatedBehavior, err)
	}
	for in, want := range map[string]int{"": 1, "identified": 1, "none": 0, "all": 2} {
		if got, err := parseBlockAgents(in); err != nil || got != want {
			t.Fatalf("parseBlockAgents(%q) = %d, %v", in, got, err)
		}
	}
	if _, err := parseBlockAgents("some"); err == nil || !strings.Contains(err.Error(), "block_agents") {
		t.Fatalf("invalid value accepted: %v", err)
	}
}

func TestBehaviorReplayStoreIsShared(t *testing.T) {
	a := &CaddyProtector{challengeKey: []byte("shared-behavior-test-key")}
	b := &CaddyProtector{challengeKey: []byte("shared-behavior-test-key")}
	other := &CaddyProtector{challengeKey: []byte("other-behavior-test-key")}
	storeA, err := a.acquireBehaviorReplayStore()
	if err != nil {
		t.Fatal(err)
	}
	storeB, err := b.acquireBehaviorReplayStore()
	if err != nil {
		t.Fatal(err)
	}
	storeOther, err := other.acquireBehaviorReplayStore()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if consumed, _ := storeA.TryConsume("digest", time.Minute, now); !consumed {
		t.Fatal("first digest not consumed")
	}
	if consumed, _ := storeB.TryConsume("digest", time.Minute, now); consumed {
		t.Fatal("instances with the same secret must share the replay store")
	}
	if consumed, _ := storeOther.TryConsume("digest", time.Minute, now); !consumed {
		t.Fatal("other secret must have its own store")
	}
	for _, bb := range []*CaddyProtector{a, b, other} {
		if err := bb.releaseShared(); err != nil {
			t.Fatal(err)
		}
	}
	if a.behaviorKey != "" {
		t.Fatal("behavior key not released")
	}
}
