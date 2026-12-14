package gate

import (
	"net/netip"
	"sync"
	"time"
)

const (
	// maxRateLimitEntries bounds each per-client table. When a table is full,
	// the least recently used entry is evicted for the new client, so a flood
	// of fresh addresses never locks out a client: at worst it resets the
	// evicted clients' buckets to full, which never rejects anybody.
	maxRateLimitEntries = 10000
	// prefixFactor scales the IPv6 /48 aggregate bucket: burst and refill rate
	// are prefixFactor times those of one client. It keeps one prefix (whose
	// owner can use 65536 /64s) from multiplying the per-client limit, without
	// touching other prefixes. IPv4 has no aggregate: addresses are scarce and
	// a shared NAT or CGNAT address would punish unrelated users.
	prefixFactor        = 16
	prefixBits          = 48
	rateLimitSweepEvery = time.Second
)

type bucket struct {
	tokens     int
	lastRefill time.Time
	lastSeen   time.Time
}

// bucketTable is a bounded LRU table of token buckets (burst tokens, one
// refilled every refill interval) per key.
type bucketTable[K comparable] struct {
	burst   int
	refill  time.Duration
	entries *lru[K, *bucket]
}

func newBucketTable[K comparable](burst int, refill time.Duration) *bucketTable[K] {
	if refill <= 0 {
		refill = time.Nanosecond
	}
	return &bucketTable[K]{burst: burst, refill: refill, entries: newLRU[K, *bucket]()}
}

// take consumes one token for key, evicting the least recently used entry when
// the table is full and key is new. evicted reports that eviction happened.
func (t *bucketTable[K]) take(key K, now time.Time) (allowed bool, retryAfter time.Duration, evicted bool) {
	b, ok := t.entries.get(key)
	if !ok {
		if t.entries.len() >= maxRateLimitEntries {
			if k, _, found := t.entries.oldest(); found {
				t.entries.remove(k)
				evicted = true
			}
		}
		b = &bucket{tokens: t.burst, lastRefill: now}
		t.entries.add(key, b)
	}
	b.lastSeen = now
	allowed, retryAfter = take(b, t.burst, t.refill, now)
	return allowed, retryAfter, evicted
}

// sweep drops entries idle long enough to be full again; the table is ordered
// by recency, so it stops at the first active one.
func (t *bucketTable[K]) sweep(now time.Time) {
	lifetime := time.Duration(t.burst) * t.refill
	for {
		k, b, ok := t.entries.oldest()
		if !ok || now.Sub(b.lastSeen) < lifetime {
			return
		}
		t.entries.remove(k)
	}
}

// rateLimiter limits attempts per client (IPv4 address or IPv6 /64) and,
// for IPv6, additionally per /48 prefix. Memory is bounded by
// 2*maxRateLimitEntries buckets.
type rateLimiter struct {
	mu        sync.Mutex
	clients   *bucketTable[netip.Addr]
	prefixes  *bucketTable[netip.Addr]
	nextSweep time.Time
}

// newRateLimiter allows perMinute attempts per client per minute (also the burst).
func newRateLimiter(perMinute int) *rateLimiter {
	refill := time.Minute / time.Duration(perMinute)
	return &rateLimiter{
		clients:  newBucketTable[netip.Addr](perMinute, refill),
		prefixes: newBucketTable[netip.Addr](perMinute*prefixFactor, refill/prefixFactor),
	}
}

// allow consumes one token for addr (and its /48 aggregate for IPv6). When it
// returns false, retryAfter is the time until a token is available. evicted
// reports that a table was full and dropped its least recently used entry.
func (l *rateLimiter) allow(addr netip.Addr, now time.Time) (allowed bool, retryAfter time.Duration, evicted bool) {
	addr = addr.Unmap()
	key := budgetAddr(addr)

	l.mu.Lock()
	defer l.mu.Unlock()

	if !now.Before(l.nextSweep) {
		l.clients.sweep(now)
		l.prefixes.sweep(now)
		l.nextSweep = now.Add(rateLimitSweepEvery)
	}

	allowed, retryAfter, evicted = l.clients.take(key, now)
	if !allowed || !addr.Is6() {
		return allowed, retryAfter, evicted
	}
	pAllowed, pRetry, pEvicted := l.prefixes.take(netip.PrefixFrom(addr, prefixBits).Masked().Addr(), now)
	return pAllowed, pRetry, evicted || pEvicted
}

// take refills b and consumes one token.
func take(b *bucket, burst int, refill time.Duration, now time.Time) (bool, time.Duration) {
	if elapsed := now.Sub(b.lastRefill); elapsed >= refill {
		refills := int(elapsed / refill)
		b.tokens = min(burst, b.tokens+refills)
		b.lastRefill = b.lastRefill.Add(time.Duration(refills) * refill)
	}
	if b.tokens == 0 {
		return false, b.lastRefill.Add(refill).Sub(now)
	}
	b.tokens--
	return true, 0
}

func retryAfterSeconds(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	return int((d + time.Second - 1) / time.Second)
}
