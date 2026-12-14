package capcore

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mustHex(tb testing.TB, s string) []byte {
	tb.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }

func consume(s NonceStore, key string, ttl time.Duration, now time.Time) bool {
	ok, _ := s.TryConsume(key, ttl, now)
	return ok
}

func TestMemoryStoreBasics(t *testing.T) {
	s := NewMemoryNonceStore(10)
	if !consume(s, "a", time.Minute, t0) {
		t.Fatal("first consume failed")
	}
	if consume(s, "a", time.Minute, t0.Add(time.Second)) {
		t.Fatal("replay accepted")
	}
	if !consume(s, "b", time.Minute, t0) {
		t.Fatal("other key rejected")
	}
	// After the TTL the key may be consumed again (token itself is expired by then).
	if !consume(s, "a", time.Minute, t0.Add(time.Minute)) {
		t.Fatal("expired key still blocked")
	}
}

func TestMemoryStoreDefaultsAndBounds(t *testing.T) {
	ms := NewMemoryNonceStore(0).(*memoryNonceStore)
	if ms.max != 100000 {
		t.Fatalf("default max = %d", ms.max)
	}
	s := NewMemoryNonceStore(3).(*memoryNonceStore)
	for i := 0; i < 3; i++ {
		if !consume(s, strconv.Itoa(i), time.Hour, t0) {
			t.Fatal(i)
		}
	}
	consumed, full := s.TryConsume("x", time.Hour, t0)
	if consumed || !full {
		t.Fatalf("consumed=%v full=%v", consumed, full)
	}
	// A replay on a full store is reported as replay, not as full.
	if consumed, full := s.TryConsume("1", time.Hour, t0); consumed || full {
		t.Fatalf("replay: consumed=%v full=%v", consumed, full)
	}
	if len(s.entries) != 3 {
		t.Fatalf("entries = %d", len(s.entries))
	}
}

func TestMemoryStoreEvictsExpired(t *testing.T) {
	s := NewMemoryNonceStore(3).(*memoryNonceStore)
	consume(s, "a", time.Second, t0)
	consume(s, "b", time.Second, t0)
	consume(s, "c", time.Hour, t0)
	// Full; "a" and "b" expired -> a full sweep frees room.
	if !consume(s, "d", time.Hour, t0.Add(2*time.Second)) {
		t.Fatal("expired entries were not evicted when full")
	}
	if len(s.entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(s.entries))
	}
}

func TestMemoryStorePeriodicSweepBoundsMemory(t *testing.T) {
	s := NewMemoryNonceStore(1_000_000).(*memoryNonceStore)
	now := t0
	for i := 0; i < 1000; i++ {
		consume(s, "old"+strconv.Itoa(i), time.Second, now)
	}
	later := now.Add(sweepInterval + time.Minute)
	consume(s, "fresh", time.Hour, later)
	if len(s.entries) != 1 {
		t.Fatalf("entries after periodic sweep = %d, want 1", len(s.entries))
	}
}

func TestMemoryStoreFullSweepIsRateLimited(t *testing.T) {
	s := NewMemoryNonceStore(2).(*memoryNonceStore)
	consume(s, "a", time.Hour, t0)
	consume(s, "b", time.Hour, t0)
	s.TryConsume("c", time.Hour, t0) // full, sweeps
	first := s.nextFullSweep
	s.TryConsume("d", time.Hour, t0.Add(10*time.Millisecond))
	if !s.nextFullSweep.Equal(first) {
		t.Fatal("full sweep ran again within a second")
	}
}

func TestMemoryStoreConcurrent(t *testing.T) {
	s := NewMemoryNonceStore(100000)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if consume(s, "k"+strconv.Itoa(i), time.Hour, t0) {
					wins.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 200 {
		t.Fatalf("wins = %d, want exactly 200 (one per key)", wins.Load())
	}
}
