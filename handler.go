package caddyprotector

import (
	"crypto/subtle"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"github.com/RobinGru/caddy_protector/v2/internal/gate"
)

// ServeHTTP prüft den Challenge-Status oder liefert eine Challenge-Seite aus.
func (bb *CaddyProtector) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	clientIP := getClientIP(r.Context(), r.RemoteAddr)

	logger := bb.logger.With(
		zap.String("client_ip", clientIP),
		zap.String("method", r.Method),
		zap.String("requested_url", redactURLForLog(r.URL)),
	)

	endpointPath, isEndpoint := bb.endpointPath(r)
	apiKeys := r.Header.Values("X-API-Key")
	if bb.BypassAPIKey != "" && !isEndpoint && len(apiKeys) == 1 && subtle.ConstantTimeCompare([]byte(apiKeys[0]), []byte(bb.BypassAPIKey)) == 1 {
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

	if isEndpoint {
		bb.gate.ServeEndpointAt(w, r, clientIP, endpointPath)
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

func safeReturnPath(r *http.Request) string {
	return gate.SafeReturnPath(r.URL.RequestURI())
}

// originalURI liefert den ursprünglichen Request-URI (Pfad und Query) aus dem
// Caddy-Replacer, falls verfügbar und ein absoluter Pfad.
func originalURI(r *http.Request) (string, bool) {
	repl, ok := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	if !ok || repl == nil {
		return "", false
	}
	val, found := repl.Get("http.request.orig_uri")
	if !found {
		return "", false
	}
	origURI, ok := val.(string)
	if !ok || origURI == "" || origURI[0] != '/' {
		return "", false
	}
	return origURI, true
}

// endpointPath liefert den Pfad, unter dem eine Challenge-Endpunkt-Anfrage
// erkannt wurde: r.URL.Path oder, falls Caddy (z. B. handle_path) ihn
// verändert hat, der ursprüngliche Pfad.
func (bb *CaddyProtector) endpointPath(r *http.Request) (string, bool) {
	if bb.gate.Handles(r.URL.Path) {
		return r.URL.Path, true
	}
	if orig, ok := originalURI(r); ok {
		origPath, _, _ := strings.Cut(orig, "?")
		if bb.gate.Handles(origPath) {
			return origPath, true
		}
	}
	return "", false
}

// getOriginalPath ermittelt den ursprünglichen Pfad aus dem Caddy-Replacer,
// falls verfügbar. Dies ist notwendig, wenn Caddy's handle_path den
// r.URL.Path modifiziert hat (z. B. /2026-domaintester/ -> /).
// Fallback ist der aktuelle r.URL.RequestURI().
func (bb *CaddyProtector) getOriginalPath(r *http.Request) string {
	if origURI, ok := originalURI(r); ok {
		return gate.SafeReturnPath(origURI)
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
