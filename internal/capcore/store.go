package capcore

import (
	"sync"
	"time"
)

// NonceStore records redeemed challenge tokens for replay protection.
type NonceStore interface {
	// Consume returns true if key was not seen before and is now recorded
	// until ttl elapses.
	Consume(key string, ttl time.Duration, now time.Time) bool
}

// fullAwareStore is optionally implemented by stores that can tell "already
// redeemed" apart from "store is full". Server prefers it when available so
// the distinction is race-free.
type fullAwareStore interface {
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
// store is full. When it is still full after sweeping, Consume returns false
// and Server reports Reason "nonce_store_full": failing closed is deliberate,
// since accepting an unrecorded token would allow replay.
func NewMemoryNonceStore(maxEntries int) NonceStore {
	if maxEntries <= 0 {
		maxEntries = 100000
	}
	return &memoryNonceStore{max: maxEntries, entries: make(map[string]time.Time)}
}

func (s *memoryNonceStore) Consume(key string, ttl time.Duration, now time.Time) bool {
	ok, _ := s.TryConsume(key, ttl, now)
	return ok
}

func (s *memoryNonceStore) TryConsume(key string, ttl time.Duration, now time.Time) (bool, bool) {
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
