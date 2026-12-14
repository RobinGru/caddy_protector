package caddyprotector

import (
	"crypto/subtle"
	"net/http"
	"net/netip"
	"net/url"

	"github.com/RobinGru/caddy_protector/v2/internal/gate"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

// ServeHTTP prüft den Challenge-Status oder liefert eine Challenge-Seite aus.
func (bb *CaddyProtector) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	clientIP := getClientIP(r.Context(), r.RemoteAddr)

	logger := bb.logger.With(
		zap.String("client_ip", clientIP),
		zap.String("method", r.Method),
		zap.String("requested_url", redactURLForLog(r.URL)),
	)

	apiKeys := r.Header.Values("X-API-Key")
	if bb.BypassAPIKey != "" && !bb.gate.Handles(r.URL.Path) && len(apiKeys) == 1 && subtle.ConstantTimeCompare([]byte(apiKeys[0]), []byte(bb.BypassAPIKey)) == 1 {
		return next.ServeHTTP(w, r)
	}
	if match, ok := bb.matchRequestRules(r); ok {
		fields := []zap.Field{
			zap.String("rule_source", match.Source),
			zap.String("rule_type", match.Type),
		}
		if match.HeaderName != "" {
			fields = append(fields, zap.String("header_name", match.HeaderName))
		}
		logger.Warn("Request durch einfache Request-Regel verworfen", fields...)
		writeBlacklistedResponse(w)
		return nil
	}

	clientAddr, clientAddrErr := netip.ParseAddr(clientIP)
	var countryCode string
	var countryFound bool
	if bb.hasCountryRules {
		countryCode, countryFound = bb.lookupCountryCode(clientAddr, clientAddrErr)
		if countryFound {
			logger = logger.With(zap.String("client_country", countryCode))
		}
		if countryFound && bb.isCountryBlacklisted(countryCode) {
			logger.Warn("Client-Land steht auf der Country-Blacklist", zap.String("client_country", countryCode))
			writeBlacklistedResponse(w)
			return nil
		}
		if bb.hasCountryWhitelist && (!countryFound || !bb.isCountryWhitelisted(countryCode)) {
			logger.Warn("Client-Land ist nicht auf der Country-Whitelist", zap.String("client_country", countryCode))
			writeBlacklistedResponse(w)
			return nil
		}
	}
	if clientAddrErr == nil && bb.isBlacklisted(clientAddr) {
		logger.Warn("Client-IP steht auf der Blacklist")
		writeBlacklistedResponse(w)
		return nil
	}

	if bb.gate.Handles(r.URL.Path) {
		bb.gate.ServeEndpoint(w, r, clientIP)
		return nil
	}

	if clientAddrErr == nil && bb.isAllowlisted(clientAddr) {
		logger.Debug("Client-IP steht auf der Allowlist")
		return next.ServeHTTP(w, r)
	}

	if bb.gate.CheckCookie(r, clientIP) {
		logger.Debug("Client hat ein gültiges Freigabe-Cookie")
		return next.ServeHTTP(w, r)
	}

	logger.Info("Challenge-Seite wird ausgeliefert")
	return bb.serveChallenge(w, r)
}

func safeReturnPathFrom(returnPath string) string {
	return gate.SafeReturnPath(returnPath)
}

func safeReturnPath(r *http.Request) string {
	return safeReturnPathFrom(r.URL.RequestURI())
}

// getOriginalPath ermittelt den ursprünglichen Pfad aus dem Caddy-Replacer,
// falls verfügbar. Dies ist notwendig, wenn Caddy's handle_path den
// r.URL.Path modifiziert hat (z. B. /2026-domaintester/ -> /).
// Fallback ist der aktuelle r.URL.RequestURI().
func (bb *CaddyProtector) getOriginalPath(r *http.Request) string {
	if repl, ok := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer); ok && repl != nil {
		val, found := repl.Get("http.request.orig_uri")
		if found {
			origURI, ok := val.(string)
			if ok && origURI != "" && origURI[0] == '/' {
				return safeReturnPathFrom(origURI)
			}
		}
	}
	return safeReturnPath(r)
}

func redactURLForLog(u *url.URL) string {
	if u == nil {
		return ""
	}
	redacted := *u
	redacted.RawQuery = ""
	redacted.ForceQuery = false
	redacted.User = nil
	redacted.Fragment = ""
	redacted.RawFragment = ""
	return redacted.String()
}

func redactHeaderURLForLog(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "[ungültige URL]"
	}
	return redactURLForLog(u)
}

func redactPathForLog(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "[ungültige URL]"
	}
	return redactURLForLog(u)
}
