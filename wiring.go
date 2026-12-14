package caddyprotector

import (
	"context"
	"fmt"
	"time"

	"github.com/RobinGru/caddy_protector/v2/internal/capcore"
	"github.com/RobinGru/caddy_protector/v2/internal/gate"
	"github.com/RobinGru/caddy_protector/v2/internal/hashwx"
)

// startGate creates the hashwx pool, the Cap core and the HTTP gate.
func (bb *CaddyProtector) startGate(ctx context.Context) error {
	pool, err := hashwx.NewPool(ctx, 0)
	if err != nil {
		return fmt.Errorf("hashwx-Pool konnte nicht erstellt werden: %w", err)
	}
	if err := bb.buildGate(pool); err != nil {
		_ = pool.Close(ctx)
		return err
	}
	bb.hashPool = pool
	return nil
}

func (bb *CaddyProtector) buildGate(hasher capcore.Hasher) error {
	core, err := capcore.New(capcore.Config{
		Secret:     bb.challengeKey,
		Difficulty: bb.Difficulty,
	}, hasher, capcore.NewMemoryNonceStore(0))
	if err != nil {
		return fmt.Errorf("Challenge-Kern konnte nicht erstellt werden: %w", err)
	}
	sameSite, err := parseSameSiteMode(bb.CookieSameSite)
	if err != nil {
		return err
	}
	g, err := gate.New(gate.Config{
		Core:     core,
		Prefix:   bb.EndpointPrefix,
		AllowFor: time.Duration(bb.AllowFor),
		Cookie: gate.CookieConfig{
			Name:     bb.CookieName,
			Path:     bb.CookiePath,
			Domain:   bb.CookieDomain,
			Secure:   bb.cookieSecureValue(),
			HTTPOnly: bb.cookieHTTPOnlyValue(),
			SameSite: sameSite,
		},
		ReturnStateKey:             bb.returnStateMACKey,
		CookieKey:                  bb.cookieMACKey,
		ChallengeRateLimit:         bb.ChallengeRateLimit,
		CookieMaxRequestsPerMinute: bb.CookieMaxRequestsPerMinute,
		CookieMaxIPs:               bb.CookieMaxIPs,
		Logger:                     bb.logger,
		Now:                        bb.testNow,
	})
	if err != nil {
		return err
	}
	bb.gate = g
	return nil
}

func boolPtr(v bool) *bool {
	return &v
}

func (bb *CaddyProtector) cookieSecureValue() bool {
	return bb.CookieSecure != nil && *bb.CookieSecure
}

func (bb *CaddyProtector) cookieHTTPOnlyValue() bool {
	return bb.CookieHTTPOnly != nil && *bb.CookieHTTPOnly
}
