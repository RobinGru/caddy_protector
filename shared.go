package caddyprotector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/caddyserver/caddy/v2"

	"github.com/RobinGru/caddy_protector/v2/internal/capcore"
	"github.com/RobinGru/caddy_protector/v2/internal/gate"
	"github.com/RobinGru/caddy_protector/v2/internal/hashwx"
)

// Process-wide state shared by all handler instances, so it survives Caddy
// config reloads (the new instance is provisioned before the old one is
// cleaned up) and is released with the last user.
var (
	hashPools            = caddy.NewUsagePool() // one hashwx pool per process
	nonceStores          = caddy.NewUsagePool() // replay protection per challenge key
	behaviorReplayStores = caddy.NewUsagePool() // behavior trace replay digests per challenge key
	gateStates           = caddy.NewUsagePool() // rate limiter and cookie budget per configuration
)

const hashPoolKey = "hashwx"

// pooled wraps a value without resources for UsagePool.
type pooled[T any] struct{ value T }

func (*pooled[T]) Destruct() error { return nil }

// pooledHashPool closes the hashwx pool when its last user is gone.
type pooledHashPool struct{ *hashwx.Pool }

func (p *pooledHashPool) Destruct() error { return p.Close(context.Background()) }

func (bb *CaddyProtector) acquireHashPool() (*hashwx.Pool, error) {
	v, _, err := hashPools.LoadOrNew(hashPoolKey, func() (caddy.Destructor, error) {
		// Not tied to the provisioning context: the pool outlives single configs.
		p, err := hashwx.NewPool(context.Background(), 0)
		if err != nil {
			return nil, fmt.Errorf("hashwx-Pool konnte nicht erstellt werden: %w", err)
		}
		return &pooledHashPool{p}, nil
	})
	if err != nil {
		return nil, err
	}
	pool := v.(*pooledHashPool).Pool
	bb.hashPool = pool
	return pool, nil
}

// acquireNonceStore returns the replay store shared by every instance with the
// same secret.
func (bb *CaddyProtector) acquireNonceStore() (capcore.NonceStore, error) {
	sum := sha256.Sum256(bb.challengeKey)
	key := hex.EncodeToString(sum[:])
	v, _, err := nonceStores.LoadOrNew(key, func() (caddy.Destructor, error) {
		return &pooled[capcore.NonceStore]{capcore.NewMemoryNonceStore(0)}, nil
	})
	if err != nil {
		return nil, err
	}
	bb.nonceKey = key
	return v.(*pooled[capcore.NonceStore]).value, nil
}

// behaviorReplayEntries bounds the behavior replay digests per secret.
const behaviorReplayEntries = 50000

// acquireBehaviorReplayStore returns the behavior replay store shared by every
// instance with the same secret (separate from the token nonce store).
func (bb *CaddyProtector) acquireBehaviorReplayStore() (capcore.BehaviorReplayStore, error) {
	sum := sha256.Sum256(bb.challengeKey)
	key := hex.EncodeToString(sum[:])
	v, _, err := behaviorReplayStores.LoadOrNew(key, func() (caddy.Destructor, error) {
		return &pooled[capcore.BehaviorReplayStore]{capcore.NewMemoryNonceStore(behaviorReplayEntries)}, nil
	})
	if err != nil {
		return nil, err
	}
	bb.behaviorKey = key
	return v.(*pooled[capcore.BehaviorReplayStore]).value, nil
}

// acquireGateState returns the rate limiter and cookie budget shared by every
// instance with the same cookie key, endpoint prefix and limits.
func (bb *CaddyProtector) acquireGateState() (*gate.State, error) {
	sum := sha256.Sum256(fmt.Appendf(slices.Clone(bb.cookieMACKey), "|%d|%d|%d|%s",
		bb.ChallengeRateLimit, bb.CookieMaxRequestsPerMinute, bb.CookieMaxIPs, bb.EndpointPrefix))
	key := hex.EncodeToString(sum[:])
	v, _, err := gateStates.LoadOrNew(key, func() (caddy.Destructor, error) {
		return &pooled[*gate.State]{gate.NewState(bb.ChallengeRateLimit, bb.CookieMaxRequestsPerMinute, bb.CookieMaxIPs)}, nil
	})
	if err != nil {
		return nil, err
	}
	bb.stateKey = key
	return v.(*pooled[*gate.State]).value, nil
}

// releaseShared gives back everything acquired by the acquire functions.
func (bb *CaddyProtector) releaseShared() error {
	var errs []error
	if bb.hashPool != nil {
		bb.hashPool = nil
		_, err := hashPools.Delete(hashPoolKey)
		errs = append(errs, err)
	}
	if bb.nonceKey != "" {
		_, err := nonceStores.Delete(bb.nonceKey)
		bb.nonceKey = ""
		errs = append(errs, err)
	}
	if bb.behaviorKey != "" {
		_, err := behaviorReplayStores.Delete(bb.behaviorKey)
		bb.behaviorKey = ""
		errs = append(errs, err)
	}
	if bb.stateKey != "" {
		_, err := gateStates.Delete(bb.stateKey)
		bb.stateKey = ""
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
