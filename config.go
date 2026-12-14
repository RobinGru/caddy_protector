package caddyprotector

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
)

// CaddyModule beschreibt das Caddy-Modul und seine Instanziierung.
func (*CaddyProtector) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.caddy_protector",
		New: func() caddy.Module { return new(CaddyProtector) },
	}
}

// Provision initialisiert das Modul, den Logger und die Standardwerte.
func (bb *CaddyProtector) Provision(ctx caddy.Context) error {
	bb.logger = ctx.Logger(bb)

	if bb.AllowFor == 0 {
		bb.AllowFor = caddy.Duration(defaultAllowFor)
	}
	if bb.EndpointPrefix == "" {
		bb.EndpointPrefix = defaultEndpointPrefix
	}
	if bb.Difficulty == 0 {
		bb.Difficulty = defaultDifficulty
	}
	if bb.ChallengeRateLimit == 0 {
		bb.ChallengeRateLimit = defaultChallengeRateLimit
	}
	if bb.CookieMaxRequestsPerMinute == 0 {
		bb.CookieMaxRequestsPerMinute = defaultCookieMaxRequestsPerMinute
	}
	if bb.CookieMaxIPs == 0 {
		bb.CookieMaxIPs = defaultCookieMaxIPs
	}
	if bb.CookieName == "" {
		bb.CookieName = defaultCookieName
	}
	if bb.CookiePath == "" {
		bb.CookiePath = "/"
	}
	if bb.CookieSecure == nil {
		bb.CookieSecure = boolPtr(true)
	}
	if bb.CookieHTTPOnly == nil {
		bb.CookieHTTPOnly = boolPtr(true)
	}
	if bb.CookieSameSite == "" {
		bb.CookieSameSite = "Lax"
	}
	// Resolve runtime placeholders such as {env.NAME}; unresolved ones are
	// rejected by Validate.
	repl := caddy.NewReplacer()
	bb.Secret = repl.ReplaceKnown(bb.Secret, "")
	bb.BypassAPIKey = repl.ReplaceKnown(bb.BypassAPIKey, "")
	if err := bb.Validate(); err != nil {
		return err
	}

	challengeTemplate, err := bb.loadChallengeTemplate()
	if err != nil {
		return err
	}
	bb.challengeTemplate = challengeTemplate

	allowlist, err := bb.loadAllowlist(ctx.Context)
	if err != nil {
		return err
	}
	bb.allowlist.Store(allowlist)
	bb.logAllowlistLoaded("initial", allowlist)

	blacklist, err := bb.loadBlacklist(ctx.Context)
	if err != nil {
		return err
	}
	bb.blacklist.Store(blacklist)
	bb.logIPListLoaded("initial", "blacklist", blacklist)

	if bb.hasCountryRules {
		countryDB, err := bb.loadCountryDB(ctx.Context)
		if err != nil {
			return err
		}
		bb.setCountryDB(countryDB)
		bb.logCountryDBLoaded("initial", countryDB)
	}

	if err := bb.startGate(); err != nil {
		return err
	}

	refreshCtx, stopRefresh := context.WithCancel(ctx.Context)
	bb.stopRefresh = stopRefresh
	if time.Duration(bb.WhitelistRefresh) > 0 && (bb.WhitelistFile != "" || bb.WhitelistURL != "") {
		bb.allowlistDone = make(chan struct{})
		go bb.runIPListRefreshLoop(refreshCtx, "allowlist", time.Duration(bb.WhitelistRefresh), bb.allowlistDone, bb.loadAllowlist, bb.allowlist.Store)
	}
	if time.Duration(bb.BlacklistRefresh) > 0 && (bb.BlacklistFile != "" || bb.BlacklistURL != "") {
		bb.blacklistDone = make(chan struct{})
		go bb.runIPListRefreshLoop(refreshCtx, "blacklist", time.Duration(bb.BlacklistRefresh), bb.blacklistDone, bb.loadBlacklist, bb.blacklist.Store)
	}
	if time.Duration(bb.CountryRefresh) > 0 && bb.CountryURL != "" && bb.hasCountryRules {
		bb.countryDone = make(chan struct{})
		go bb.runCountryRefreshLoop(refreshCtx, time.Duration(bb.CountryRefresh), bb.countryDone)
	}

	bb.logger.Info("CaddyProtector-Modul erfolgreich initialisiert",
		zap.Duration("allow_for", time.Duration(bb.AllowFor)),
		zap.String("endpoint_prefix", bb.EndpointPrefix),
		zap.Uint64("difficulty", bb.Difficulty),
		zap.Int("challenge_rate_limit", bb.ChallengeRateLimit),
		zap.Int("cookie_max_requests_per_minute", bb.CookieMaxRequestsPerMinute),
		zap.Int("cookie_max_ips", bb.CookieMaxIPs),
		zap.String("cookie_name", bb.CookieName),
		zap.String("cookie_path", bb.CookiePath),
		zap.String("cookie_domain", bb.CookieDomain),
		zap.Bool("cookie_secure", bb.cookieSecureValue()),
		zap.Bool("cookie_http_only", bb.cookieHTTPOnlyValue()),
		zap.String("cookie_same_site", bb.CookieSameSite),
		zap.Strings("whitelist_ips", bb.WhitelistIPs),
		zap.String("whitelist_file", bb.WhitelistFile),
		zap.String("whitelist_url", redactHeaderURLForLog(bb.WhitelistURL)),
		zap.Duration("whitelist_refresh", time.Duration(bb.WhitelistRefresh)),
		zap.Strings("whitelist_countries", bb.WhitelistCountries),
		zap.Strings("blacklist_ips", bb.BlacklistIPs),
		zap.String("blacklist_file", bb.BlacklistFile),
		zap.String("blacklist_url", redactHeaderURLForLog(bb.BlacklistURL)),
		zap.Duration("blacklist_refresh", time.Duration(bb.BlacklistRefresh)),
		zap.Strings("blacklist_countries", bb.BlacklistCountries),
		zap.String("country_url", redactHeaderURLForLog(bb.CountryURL)),
		zap.Duration("country_url_refresh", time.Duration(bb.CountryRefresh)),
	)
	return nil
}

// Validate prüft die Konfiguration.
func (bb *CaddyProtector) Validate() error {
	whitelistCountries, err := normalizeCountryCodes("whitelist_country", bb.WhitelistCountries)
	if err != nil {
		return err
	}
	blacklistCountries, err := normalizeCountryCodes("blacklist_country", bb.BlacklistCountries)
	if err != nil {
		return err
	}
	bb.WhitelistCountries = whitelistCountries
	bb.BlacklistCountries = blacklistCountries
	bb.whitelistCountrySet = countryCodeSet(whitelistCountries)
	bb.blacklistCountrySet = countryCodeSet(blacklistCountries)
	bb.hasCountryRules = len(bb.WhitelistCountries) > 0 || len(bb.BlacklistCountries) > 0
	bb.hasCountryWhitelist = len(bb.WhitelistCountries) > 0

	if err := validateIPListConfig("whitelist", bb.WhitelistIPs, bb.WhitelistFile, bb.WhitelistURL, bb.WhitelistRefresh); err != nil {
		return err
	}
	if err := validateIPListConfig("blacklist", bb.BlacklistIPs, bb.BlacklistFile, bb.BlacklistURL, bb.BlacklistRefresh); err != nil {
		return err
	}
	if err := validateCountryConfig(bb.WhitelistCountries, bb.BlacklistCountries, bb.CountryURL, bb.CountryRefresh); err != nil {
		return err
	}
	if time.Duration(bb.AllowFor) <= 0 {
		return fmt.Errorf("allow_for muss größer als 0 sein")
	}
	if len(bb.Secret) < minSecretBytes || strings.TrimSpace(bb.Secret) != bb.Secret {
		return fmt.Errorf("secret muss mindestens %d Byte lang sein und darf keine führenden oder abschließenden Leerzeichen enthalten", minSecretBytes)
	}
	if hasPlaceholder(bb.Secret) {
		return fmt.Errorf("secret enthält einen nicht aufgelösten Platzhalter ({...})")
	}
	if hasPlaceholder(bb.BypassAPIKey) {
		return fmt.Errorf("bypass_api_key enthält einen nicht aufgelösten Platzhalter ({...})")
	}
	if bb.BypassAPIKey != "" && (len(bb.BypassAPIKey) < 32 || strings.TrimSpace(bb.BypassAPIKey) != bb.BypassAPIKey) {
		return fmt.Errorf("bypass_api_key muss mindestens 32 Byte lang sein und darf keine führenden oder abschließenden Leerzeichen enthalten")
	}
	if _, err := parseBlockAgents(bb.BlockAgents); err != nil {
		return err
	}
	if err := validateEndpointPrefix(bb.EndpointPrefix); err != nil {
		return err
	}
	if bb.Difficulty < 1 || bb.Difficulty > maxDifficulty {
		return fmt.Errorf("difficulty muss zwischen 1 und %d liegen", maxDifficulty)
	}
	if bb.ChallengeRateLimit < 1 || bb.ChallengeRateLimit > maxRateLimitPerMinute {
		return fmt.Errorf("challenge_rate_limit muss zwischen 1 und %d liegen", maxRateLimitPerMinute)
	}
	if bb.CookieMaxRequestsPerMinute < 1 {
		return fmt.Errorf("cookie_max_requests_per_minute muss mindestens 1 sein")
	}
	if bb.CookieMaxIPs < 1 {
		return fmt.Errorf("cookie_max_ips muss mindestens 1 sein")
	}
	secretMaterial := []byte(bb.Secret)
	bb.returnStateMACKey = deriveMACKey(returnStateContext, secretMaterial)
	bb.cookieMACKey = deriveMACKey(cookieMACContext, secretMaterial)
	bb.challengeKey = deriveMACKey(capChallengeContext, secretMaterial)
	if bb.CookieName == "" {
		return fmt.Errorf("cookie_name darf nicht leer sein")
	}
	if bb.CookiePath == "" || bb.CookiePath[0] != '/' {
		return fmt.Errorf("cookie_path muss mit '/' beginnen")
	}
	if _, err := parseSameSiteMode(bb.CookieSameSite); err != nil {
		return err
	}
	if err := bb.compileRequestRules(); err != nil {
		return err
	}
	return nil
}

// hasPlaceholder reports leftover "{...}" placeholder syntax.
func hasPlaceholder(v string) bool {
	open := strings.IndexByte(v, '{')
	return open >= 0 && strings.IndexByte(v[open:], '}') >= 0
}

// validateEndpointPrefix requires a canonical local absolute path below "/":
// it starts and ends with "/", has no empty, "." or ".." segments and only
// printable ASCII without '\\', '?', '#' or '%'.
func validateEndpointPrefix(prefix string) error {
	const msg = "endpoint_prefix muss ein kanonischer lokaler Pfad sein: mit '/' beginnen und enden, nicht nur '/', ohne '//', '.'- oder '..'-Segmente und ohne Leerzeichen, Steuerzeichen oder die Zeichen \\ ? # %"
	if len(prefix) < 2 || prefix[0] != '/' || prefix[len(prefix)-1] != '/' {
		return errors.New(msg)
	}
	for i := 0; i < len(prefix); i++ {
		if c := prefix[i]; c <= ' ' || c >= 0x7f || strings.IndexByte(`\?#%`, c) >= 0 {
			return errors.New(msg)
		}
	}
	if path.Clean(prefix)+"/" != prefix {
		return errors.New(msg)
	}
	return nil
}

// parseBlockAgents maps block_agents to the capcore level (none 0, identified
// 1, all 2); empty selects the default "identified".
func parseBlockAgents(v string) (int, error) {
	switch v {
	case "", "identified":
		return 1, nil
	case "none":
		return 0, nil
	case "all":
		return 2, nil
	}
	return 0, fmt.Errorf("ungültiger block_agents-Wert %q: erlaubt sind none, identified und all", v)
}
