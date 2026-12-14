package gate

import (
	"net/netip"
	"sync"
	"time"
)

// maxRateLimitEntries bounds the per-IP state; further new identities are
// rejected (fail closed) until old entries expire.
const maxRateLimitEntries = 10000

type rateLimitEntry struct {
	tokens     int
	lastRefill time.Time
}

// rateLimiter is a per-IP token bucket: burst tokens, one refilled every
// refill interval.
type rateLimiter struct {
	burst  int
	refill time.Duration

	mu      sync.Mutex
	entries map[netip.Addr]rateLimitEntry
}

// newRateLimiter allows perMinute attempts per IP per minute (also the burst).
func newRateLimiter(perMinute int) *rateLimiter {
	return &rateLimiter{
		burst:   perMinute,
		refill:  time.Minute / time.Duration(perMinute),
		entries: make(map[netip.Addr]rateLimitEntry),
	}
}

// allow consumes one token for addr. When it returns false, retryAfter is the
// time until a token is available.
func (l *rateLimiter) allow(addr netip.Addr, now time.Time) (allowed bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	lifetime := time.Duration(l.burst) * l.refill
	for a, e := range l.entries {
		if now.Sub(e.lastRefill) >= lifetime {
			delete(l.entries, a)
		}
	}

	entry, exists := l.entries[addr]
	if !exists {
		if len(l.entries) >= maxRateLimitEntries {
			return false, l.refill
		}
		entry = rateLimitEntry{tokens: l.burst, lastRefill: now}
	}

	if elapsed := now.Sub(entry.lastRefill); elapsed >= l.refill {
		refills := int(elapsed / l.refill)
		entry.tokens = min(l.burst, entry.tokens+refills)
		entry.lastRefill = entry.lastRefill.Add(time.Duration(refills) * l.refill)
	}
	if entry.tokens == 0 {
		return false, entry.lastRefill.Add(l.refill).Sub(now)
	}

	entry.tokens--
	l.entries[addr] = entry
	return true, 0
}

func retryAfterSeconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	return int((d + time.Second - 1) / time.Second)
}
