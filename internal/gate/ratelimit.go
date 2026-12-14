package gate

import (
	"net/netip"
	"sync"
	"time"
)

const (
	// maxRateLimitEntries bounds the per-client state. Clients that find the
	// table full are served from one shared overflow bucket instead of being
	// rejected, so a flood of fresh addresses cannot lock out new clients.
	maxRateLimitEntries = 10000
	// overflowFactor scales the overflow bucket: burst and refill rate are
	// overflowFactor times those of a single client.
	overflowFactor      = 10
	rateLimitSweepEvery = time.Second
)

type rateLimitEntry struct {
	tokens     int
	lastRefill time.Time
}

// rateLimiter is a token bucket per client (IPv4 address or IPv6 /64): burst
// tokens, one refilled every refill interval.
type rateLimiter struct {
	burst  int
	refill time.Duration

	mu        sync.Mutex
	entries   map[netip.Addr]rateLimitEntry
	overflow  rateLimitEntry
	nextSweep time.Time
}

// newRateLimiter allows perMinute attempts per client per minute (also the burst).
func newRateLimiter(perMinute int) *rateLimiter {
	return &rateLimiter{
		burst:   perMinute,
		refill:  time.Minute / time.Duration(perMinute),
		entries: make(map[netip.Addr]rateLimitEntry),
	}
}

// allow consumes one token for addr. When it returns false, retryAfter is the
// time until a token is available. overflowed reports that the client was
// untracked because the table is full and used the shared overflow bucket.
func (l *rateLimiter) allow(addr netip.Addr, now time.Time) (allowed bool, retryAfter time.Duration, overflowed bool) {
	key := budgetAddr(addr)

	l.mu.Lock()
	defer l.mu.Unlock()

	if !now.Before(l.nextSweep) {
		l.sweep(now)
		l.nextSweep = now.Add(rateLimitSweepEvery)
	}

	entry, exists := l.entries[key]
	if !exists && len(l.entries) >= maxRateLimitEntries {
		allowed, retryAfter = l.takeOverflow(now)
		return allowed, retryAfter, true
	}
	if !exists {
		entry = rateLimitEntry{tokens: l.burst, lastRefill: now}
	}
	allowed, retryAfter = take(&entry, l.burst, l.refill, now)
	l.entries[key] = entry
	return allowed, retryAfter, false
}

func (l *rateLimiter) takeOverflow(now time.Time) (bool, time.Duration) {
	burst := l.burst * overflowFactor
	refill := l.refill / overflowFactor
	if refill <= 0 {
		refill = time.Nanosecond
	}
	if l.overflow.lastRefill.IsZero() {
		l.overflow = rateLimitEntry{tokens: burst, lastRefill: now}
	}
	return take(&l.overflow, burst, refill, now)
}

// sweep evicts entries that have been idle long enough to be full again.
func (l *rateLimiter) sweep(now time.Time) {
	lifetime := time.Duration(l.burst) * l.refill
	for a, e := range l.entries {
		if now.Sub(e.lastRefill) >= lifetime {
			delete(l.entries, a)
		}
	}
}

// take refills e and consumes one token.
func take(e *rateLimitEntry, burst int, refill time.Duration, now time.Time) (bool, time.Duration) {
	if elapsed := now.Sub(e.lastRefill); elapsed >= refill {
		refills := int(elapsed / refill)
		e.tokens = min(burst, e.tokens+refills)
		e.lastRefill = e.lastRefill.Add(time.Duration(refills) * refill)
	}
	if e.tokens == 0 {
		return false, e.lastRefill.Add(refill).Sub(now)
	}
	e.tokens--
	return true, 0
}

func retryAfterSeconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	return int((d + time.Second - 1) / time.Second)
}
