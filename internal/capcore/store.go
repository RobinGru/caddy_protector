package capcore

import (
	"sync"
	"time"
)

// NonceStore records redeemed challenge tokens for replay protection.
type NonceStore interface {
	// TryConsume records key until ttl elapses. consumed is true if key was
	// not seen before. full is true if key was new but could not be recorded
	// because the store is at capacity (then consumed is false); a replay on a
	// full store is reported as consumed=false, full=false.
	TryConsume(key string, ttl time.Duration, now time.Time) (consumed, full bool)
}

const sweepInterval = 30 * time.Second

type memoryNonceStore struct {
	mu        sync.Mutex
	max       int
	entries   map[string]time.Time // key -> expiry
	nextSweep time.Time

	nextFullSweep time.Time
}

// NewMemoryNonceStore returns an in-memory NonceStore holding at most
// maxEntries live keys (<= 0 selects 100000). Expired keys are evicted lazily
// on lookup, by a full sweep at most every 30 seconds, and by a sweep when the
// store is full. When it is still full after sweeping, TryConsume reports full
// and Server reports Reason "nonce_store_full": failing closed is deliberate,
// since accepting an unrecorded token would allow replay.
func NewMemoryNonceStore(maxEntries int) NonceStore {
	if maxEntries <= 0 {
		maxEntries = 100000
	}
	return &memoryNonceStore{max: maxEntries, entries: make(map[string]time.Time)}
}

func (s *memoryNonceStore) TryConsume(key string, ttl time.Duration, now time.Time) (consumed, full bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if now.After(s.nextSweep) {
		s.sweep(now)
		s.nextSweep = now.Add(sweepInterval)
	}
	if exp, seen := s.entries[key]; seen {
		if now.Before(exp) {
			return false, false
		}
		delete(s.entries, key)
	}
	if len(s.entries) >= s.max {
		// Rate-limit full sweeps so a flood against a full store stays O(1).
		if now.After(s.nextFullSweep) {
			s.sweep(now)
			s.nextFullSweep = now.Add(time.Second)
		}
		if len(s.entries) >= s.max {
			return false, true
		}
	}
	s.entries[key] = now.Add(ttl)
	return true, false
}

func (s *memoryNonceStore) sweep(now time.Time) {
	for k, exp := range s.entries {
		if !now.Before(exp) {
			delete(s.entries, k)
		}
	}
}
