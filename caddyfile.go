// Package caddyprotector provides a HTTP middleware with a built-in proof-of-work challenge module for Caddy.
package caddyprotector

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	caddy.RegisterModule(&CaddyProtector{})
	httpcaddyfile.RegisterHandlerDirective("caddy_protector", parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("caddy_protector", "before", "basic_auth")
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var m = new(CaddyProtector)
	err := m.UnmarshalCaddyfile(h.Dispenser)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// UnmarshalCaddyfile liest die Konfiguration aus dem Caddyfile.
func (bb *CaddyProtector) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		for d.NextBlock(0) {
			if err := bb.parseCaddyfileDirective(d); err != nil {
				return err
			}
		}
	}
	return nil
}

func (bb *CaddyProtector) parseCaddyfileDirective(d *caddyfile.Dispenser) error {
	param := d.Val()
	switch param {
	case "disable_csp_header":
		if d.CountRemainingArgs() != 0 {
			return d.ArgErr()
		}
		bb.DisableCSPHeader = true
		return nil
	case "block_automated_browsers":
		switch d.CountRemainingArgs() {
		case 0:
			bb.BlockAutomatedBrowsers = true
		case 1:
			d.NextArg()
			value, err := strconv.ParseBool(d.Val())
			if err != nil {
				return d.Errf("ungültiger block_automated_browsers-Wert: %v", err)
			}
			bb.BlockAutomatedBrowsers = value
		default:
			return d.ArgErr()
		}
		return nil
	case "block_automated_behavior":
		switch d.CountRemainingArgs() {
		case 0:
			bb.BlockAutomatedBehavior = true
		case 1:
			d.NextArg()
			value, err := strconv.ParseBool(d.Val())
			if err != nil {
				return d.Errf("ungültiger block_automated_behavior-Wert: %v", err)
			}
			bb.BlockAutomatedBehavior = value
		default:
			return d.ArgErr()
		}
		return nil
	case "whitelist_country", "blacklist_country":
		args := d.RemainingArgs()
		if len(args) == 0 {
			return d.ArgErr()
		}
		if param == "whitelist_country" {
			bb.WhitelistCountries = append(bb.WhitelistCountries, args...)
		} else {
			bb.BlacklistCountries = append(bb.BlacklistCountries, args...)
		}
		return nil
	case "deny_header_substring":
		args := d.RemainingArgs()
		if len(args) != 2 {
			return d.Errf("deny_header_substring erwartet genau 2 Argumente: <header-name> <value>")
		}
		bb.DenyHeaderSubstrings = append(bb.DenyHeaderSubstrings, HeaderSubstringRule{Name: args[0], Needle: args[1]})
		return nil
	}

	var arg string
	if !d.AllArgs(&arg) {
		return d.ArgErr()
	}
	return bb.setCaddyfileOption(d, param, arg)
}

func (bb *CaddyProtector) setCaddyfileOption(d *caddyfile.Dispenser, param, arg string) error {
	switch param {
	case "allow_for":
		duration, err := parseMinutesDuration(arg)
		if err != nil {
			return d.Errf("ungültige allow_for-Dauer: %v", err)
		}
		bb.AllowFor = caddy.Duration(duration)
	case "block_agents":
		bb.BlockAgents = arg
	case "secret":
		bb.Secret = arg
	case "endpoint_prefix":
		bb.EndpointPrefix = arg
	case "difficulty":
		value, err := strconv.ParseUint(arg, 10, 64)
		if err != nil {
			return d.Errf("ungültiger difficulty-Wert: %v", err)
		}
		bb.Difficulty = value
	case "challenge_rate_limit":
		return parseIntOption(d, param, arg, &bb.ChallengeRateLimit)
	case "cookie_max_requests_per_minute":
		return parseIntOption(d, param, arg, &bb.CookieMaxRequestsPerMinute)
	case "cookie_max_ips":
		return parseIntOption(d, param, arg, &bb.CookieMaxIPs)
	case "bypass_api_key":
		bb.BypassAPIKey = arg
	case "cookie_name":
		bb.CookieName = arg
	case "cookie_path":
		bb.CookiePath = arg
	case "cookie_domain":
		bb.CookieDomain = arg
	case "cookie_secure":
		value, err := strconv.ParseBool(arg)
		if err != nil {
			return d.Errf("ungültiger cookie_secure-Wert: %v", err)
		}
		bb.CookieSecure = &value
	case "cookie_http_only":
		value, err := strconv.ParseBool(arg)
		if err != nil {
			return d.Errf("ungültiger cookie_http_only-Wert: %v", err)
		}
		bb.CookieHTTPOnly = &value
	case "cookie_same_site":
		bb.CookieSameSite = arg
	case "deny_path_prefix":
		bb.DenyPathPrefixes = append(bb.DenyPathPrefixes, arg)
	case "deny_query_substring":
		bb.DenyQuerySubstrings = append(bb.DenyQuerySubstrings, arg)
	case "whitelist_ip":
		bb.WhitelistIPs = append(bb.WhitelistIPs, arg)
	case "whitelist_file":
		bb.WhitelistFile = arg
	case "whitelist_url":
		bb.WhitelistURL = arg
	case "whitelist_refresh":
		duration, err := parseMinutesDuration(arg)
		if err != nil {
			return d.Errf("ungültige whitelist_refresh-Dauer: %v", err)
		}
		bb.WhitelistRefresh = caddy.Duration(duration)
	case "blacklist_ip":
		bb.BlacklistIPs = append(bb.BlacklistIPs, arg)
	case "blacklist_file":
		bb.BlacklistFile = arg
	case "blacklist_url":
		bb.BlacklistURL = arg
	case "blacklist_refresh":
		duration, err := parseMinutesDuration(arg)
		if err != nil {
			return d.Errf("ungültige blacklist_refresh-Dauer: %v", err)
		}
		bb.BlacklistRefresh = caddy.Duration(duration)
	case "country_url":
		bb.CountryURL = arg
	case "country_url_refresh":
		duration, err := parseMinutesDuration(arg)
		if err != nil {
			return d.Errf("ungültige country_url_refresh-Dauer: %v", err)
		}
		bb.CountryRefresh = caddy.Duration(duration)
	case "template":
		bb.TemplatePath = arg
	default:
		return d.Errf("unbekannte Option: %s", param)
	}
	return nil
}

func parseIntOption(d *caddyfile.Dispenser, name, arg string, target *int) error {
	value, err := strconv.Atoi(arg)
	if err != nil {
		return d.Errf("ungültiger %s-Wert: %v", name, err)
	}
	*target = value
	return nil
}

func parseMinutesDuration(raw string) (time.Duration, error) {
	if raw == "" {
		return 0, fmt.Errorf("die Dauer muss in Minuten angegeben werden")
	}

	minutesText := strings.TrimSuffix(raw, "m")
	if minutesText == "" || strings.ContainsAny(minutesText, ".+-") {
		return 0, fmt.Errorf("die Dauer muss als positive ganze Minuten angegeben werden, z. B. 120 oder 120m")
	}

	minutes, err := strconv.ParseInt(minutesText, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("die Dauer muss als positive ganze Minuten angegeben werden, z. B. 120 oder 120m")
	}
	if minutes <= 0 {
		return 0, fmt.Errorf("die Dauer muss größer als 0 Minuten sein")
	}

	if minutes > math.MaxInt64/int64(time.Minute) {
		return 0, fmt.Errorf("die Minutenangabe überschreitet die maximal darstellbare Dauer")
	}

	return time.Duration(minutes) * time.Minute, nil
}
