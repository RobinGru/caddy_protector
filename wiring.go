package caddyprotector

import (
	"fmt"
	"time"

	"github.com/RobinGru/caddy_protector/v2/internal/capcore"
	"github.com/RobinGru/caddy_protector/v2/internal/gate"
)

// startGate acquires the process-wide hashwx pool and builds the Cap core and
// the HTTP gate on top of it.
func (bb *CaddyProtector) startGate() error {
	pool, err := bb.acquireHashPool()
	if err != nil {
		return err
	}
	return bb.buildGate(pool)
}

func (bb *CaddyProtector) buildGate(hasher capcore.Hasher) error {
	store, err := bb.acquireNonceStore()
	if err != nil {
		return err
	}
	replay, err := bb.acquireBehaviorReplayStore()
	if err != nil {
		return err
	}
	blockAgents, err := parseBlockAgents(bb.BlockAgents)
	if err != nil {
		return err
	}
	var behavior capcore.BehaviorPolicy
	if !bb.testNoInstrumentation {
		behavior = capcore.BehaviorPolicy{BlockAgents: blockAgents, BlockAutomatedBehavior: bb.BlockAutomatedBehavior}
	}
	core, err := capcore.New(capcore.Config{
		Secret:     bb.challengeKey,
		Difficulty: bb.Difficulty,

		Instrumentation:        !bb.testNoInstrumentation,
		BlockAutomatedBrowsers: bb.BlockAutomatedBrowsers && !bb.testNoInstrumentation,
		Behavior:               behavior,
		BehaviorReplay:         replay,
	}, hasher, store)
	if err != nil {
		return fmt.Errorf("Challenge-Kern konnte nicht erstellt werden: %w", err)
	}
	state, err := bb.acquireGateState()
	if err != nil {
		return err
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
		State:                      state,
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
