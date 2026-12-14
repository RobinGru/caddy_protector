package caddyprotector

import (
	"context"
	"html/template"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/oschwald/maxminddb-golang/v2"
	"go.uber.org/zap"

	"github.com/RobinGru/caddy_protector/v2/internal/gate"
	"github.com/RobinGru/caddy_protector/v2/internal/hashwx"
)

const (
	defaultEndpointPrefix             = "/__caddy_protector/"
	defaultAllowFor                   = 1800 * time.Minute
	defaultCookieName                 = "caddy_protector"
	defaultDifficulty                 = 400000
	maxDifficulty                     = 1000000000
	defaultChallengeRateLimit         = 30
	defaultCookieMaxRequestsPerMinute = 600
	defaultCookieMaxIPs               = 8
	maxRateLimitPerMinute             = 1000000
	minSecretBytes                    = 32
	maxIPListBytes                    = 100 << 20
	maxCountryDBBytes                 = 100 << 20
	returnStateContext                = "caddy_protector:return_state:v1"
	cookieMACContext                  = "caddy_protector:cookie_mac:v2"
	capChallengeContext               = "caddy_protector:cap_challenge:v1"
	configRuleSource                  = "config"
	cspSelfSource                     = "'self'"
)

type ipAllowlist struct {
	exactIPs map[netip.Addr]struct{}
	prefixes []netip.Prefix
	sources  []string
	entries  int
}

type allowlistParseResult struct {
	exactIPs map[netip.Addr]struct{}
	prefixes map[string]netip.Prefix
	sources  []string
	entries  int
}

type allowlistEntry struct {
	addr   netip.Addr
	prefix netip.Prefix
}

type countryDB struct {
	reader *maxminddb.Reader
	source string
	size   int
}

type geoIPCountryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// HeaderSubstringRule describes a header name and a substring to deny.
type HeaderSubstringRule struct {
	Name   string `json:"name"`
	Needle string `json:"needle"`
}

type compiledStringRule struct {
	Value  string
	Source string
}

type compiledHeaderRule struct {
	Name   string
	Needle string
	Source string
}

type requestRuleMatch struct {
	Source     string
	Type       string
	HeaderName string
}

// CaddyProtector is a Caddy middleware module that protects requests with a
// built-in proof-of-work challenge and sets a signed allow cookie after verification.
type CaddyProtector struct {
	// TemplatePath is the path to a custom HTML template.
	TemplatePath string `json:"template,omitempty"`

	// DisableCSPHeader disables the CSP header set by CaddyProtector.
	DisableCSPHeader bool `json:"disable_csp_header,omitempty"`

	// BlockAutomatedBrowsers rejects clients whose instrumentation detected an
	// automated browser (403). Off, detections are only logged.
	BlockAutomatedBrowsers bool `json:"block_automated_browsers,omitempty"`

	// BlockAgents selects which detected AI agents are rejected (403): "none",
	// "identified" (high-confidence detections, default) or "all".
	BlockAgents string `json:"block_agents,omitempty"`

	// BlockAutomatedBehavior rejects clients whose interaction behavior is
	// classified as automated (403). Off, the verdict is only logged.
	BlockAutomatedBehavior bool `json:"block_automated_behavior,omitempty"`

	// AllowFor determines how long a successfully verified client remains allowed.
	AllowFor caddy.Duration `json:"allow_for,omitempty"`

	// Secret is the master secret all keys are derived from (>= 32 bytes).
	Secret string `json:"secret,omitempty"`

	// EndpointPrefix is the URL prefix of the challenge endpoints and assets.
	EndpointPrefix string `json:"endpoint_prefix,omitempty"`

	// Difficulty is the total hashwx difficulty of a challenge.
	Difficulty uint64 `json:"difficulty,omitempty"`

	// ChallengeRateLimit limits challenge and redeem requests per client IP and minute.
	ChallengeRateLimit int `json:"challenge_rate_limit,omitempty"`

	// CookieMaxRequestsPerMinute limits the requests per minute of one allow cookie.
	CookieMaxRequestsPerMinute int `json:"cookie_max_requests_per_minute,omitempty"`

	// CookieMaxIPs limits the distinct client IPs one allow cookie may be used from.
	CookieMaxIPs int `json:"cookie_max_ips,omitempty"`

	// BypassAPIKey allows X-API-Key requests to skip all protection.
	BypassAPIKey string `json:"bypass_api_key,omitempty"`

	// CookieName is the name of the allow cookie.
	CookieName string `json:"cookie_name,omitempty"`

	// CookiePath is the path of the allow cookie.
	CookiePath string `json:"cookie_path,omitempty"`

	// CookieDomain optionally sets the domain of the allow cookie.
	CookieDomain string `json:"cookie_domain,omitempty"`

	// CookieSecure controls the Secure flag of the allow cookie.
	CookieSecure *bool `json:"cookie_secure,omitempty"`

	// CookieHTTPOnly controls the HttpOnly flag of the allow cookie.
	CookieHTTPOnly *bool `json:"cookie_http_only,omitempty"`

	// CookieSameSite controls the SameSite attribute of the allow cookie.
	CookieSameSite string `json:"cookie_same_site,omitempty"`

	// DenyPathPrefixes denies requests with matching path prefixes.
	DenyPathPrefixes []string `json:"deny_path_prefix,omitempty"`

	// DenyQuerySubstrings denies requests with matching query substrings.
	DenyQuerySubstrings []string `json:"deny_query_substring,omitempty"`

	// DenyHeaderSubstrings denies requests with matching header substrings.
	DenyHeaderSubstrings []HeaderSubstringRule `json:"deny_header_substring,omitempty"`

	// WhitelistIPs are IPs or CIDR prefixes allowed without a challenge.
	WhitelistIPs []string `json:"whitelist_ip,omitempty"`

	// WhitelistFile points to a file with IP or CIDR entries.
	WhitelistFile string `json:"whitelist_file,omitempty"`

	// WhitelistURL points to a URL with IP or CIDR entries.
	WhitelistURL string `json:"whitelist_url,omitempty"`

	// WhitelistRefresh determines the refresh interval for file and URL sources.
	WhitelistRefresh caddy.Duration `json:"whitelist_refresh,omitempty"`

	// WhitelistCountries limits requests to specific ISO-3166-1 alpha-2 countries.
	WhitelistCountries []string `json:"whitelist_country,omitempty"`

	// BlacklistIPs are IPs or CIDR prefixes denied immediately.
	BlacklistIPs []string `json:"blacklist_ip,omitempty"`

	// BlacklistFile points to a file with IP or CIDR entries.
	BlacklistFile string `json:"blacklist_file,omitempty"`

	// BlacklistURL points to a URL with IP or CIDR entries.
	BlacklistURL string `json:"blacklist_url,omitempty"`

	// BlacklistRefresh determines the refresh interval for file and URL sources.
	BlacklistRefresh caddy.Duration `json:"blacklist_refresh,omitempty"`

	// BlacklistCountries denies requests from specific ISO-3166-1 alpha-2 countries.
	BlacklistCountries []string `json:"blacklist_country,omitempty"`

	// CountryURL points to a MaxMind MMDB for country lookups.
	CountryURL string `json:"country_url,omitempty"`

	// CountryRefresh determines the refresh interval for the country MMDB.
	CountryRefresh caddy.Duration `json:"country_url_refresh,omitempty"`

	challengeTemplate     *template.Template
	logger                *zap.Logger
	allowlist             atomic.Value
	blacklist             atomic.Value
	countryDBMu           sync.RWMutex
	countryDB             *countryDB
	stopRefresh           context.CancelFunc
	allowlistDone         chan struct{}
	blacklistDone         chan struct{}
	countryDone           chan struct{}
	whitelistCountrySet   map[string]struct{}
	blacklistCountrySet   map[string]struct{}
	hasCountryRules       bool
	hasCountryWhitelist   bool
	testCountryLookup     func(netip.Addr) (string, bool)
	testCountryLoader     func(context.Context, string) (*countryDB, error)
	testOutboundTransport http.RoundTripper
	returnStateMACKey     []byte
	cookieMACKey          []byte
	challengeKey          []byte
	gate                  *gate.Gate
	hashPool              *hashwx.Pool // shared, see shared.go
	nonceKey              string       // key of the shared nonce store, "" if not held
	behaviorKey           string       // key of the shared behavior replay store, "" if not held
	stateKey              string       // key of the shared gate state, "" if not held
	testNow               func() time.Time
	testNoInstrumentation bool // tests only: flow tests solve hashwx in Go and cannot run the browser script
	compiledPathRules     []compiledStringRule
	compiledQueryRules    []compiledStringRule
	compiledHeaderRules   []compiledHeaderRule
}
