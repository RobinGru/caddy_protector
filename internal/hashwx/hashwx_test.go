package hashwx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"
)

type vector struct {
	Seed  string `json:"seed"`
	Nonce string `json:"nonce"`
	Hash  string `json:"hash"`
}

func loadVectors(tb testing.TB) []vector {
	tb.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		tb.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(data, &vs); err != nil {
		tb.Fatal(err)
	}
	if len(vs) < 20 {
		tb.Fatalf("only %d vectors", len(vs))
	}
	return vs
}

func (v vector) parse(tb testing.TB) (seed [32]byte, nonce, want uint64) {
	tb.Helper()
	b, err := hex.DecodeString(v.Seed)
	if err != nil || len(b) != 32 {
		tb.Fatalf("bad seed %q", v.Seed)
	}
	copy(seed[:], b)
	nonce, err = strconv.ParseUint(v.Nonce, 10, 64)
	if err != nil {
		tb.Fatal(err)
	}
	want, err = strconv.ParseUint(v.Hash, 10, 64)
	if err != nil {
		tb.Fatal(err)
	}
	return seed, nonce, want
}

func newTestPool(tb testing.TB, size int) *Pool {
	tb.Helper()
	p, err := NewPool(context.Background(), size)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = p.Close(context.Background()) })
	return p
}

func TestWASMPin(t *testing.T) {
	if len(WASM()) != 12541 {
		t.Fatalf("size = %d, want 12541", len(WASM()))
	}
	sum := sha256.Sum256(WASM())
	if got := hex.EncodeToString(sum[:]); got != wasmSHA256 {
		t.Fatalf("sha256 = %s, want %s", got, wasmSHA256)
	}
	if err := verifyPin(); err != nil {
		t.Fatal(err)
	}
}

func TestKnownAnswerVectors(t *testing.T) {
	p := newTestPool(t, 2)
	for _, v := range loadVectors(t) {
		seed, nonce, want := v.parse(t)
		got, err := p.Hash(context.Background(), seed, nonce)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("seed %s nonce %d: got %d, want %d", v.Seed, nonce, got, want)
		}
	}
}

func TestConcurrentHash(t *testing.T) {
	p := newTestPool(t, 2)
	vs := loadVectors(t)
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for i := range 20 {
				v := vs[(g+i)%len(vs)]
				seed, nonce, want := v.parse(t)
				got, err := p.Hash(context.Background(), seed, nonce)
				if err != nil {
					t.Error(err)
					return
				}
				if got != want {
					t.Errorf("seed %s nonce %d: got %d, want %d", v.Seed, nonce, got, want)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestHashRespectsContextWhileWaiting(t *testing.T) {
	p := newTestPool(t, 1)
	held := <-p.free // exhaust the pool
	defer func() { p.free <- held }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := p.Hash(ctx, [32]byte{}, 0)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want DeadlineExceeded", err)
	}
}

func TestHashAfterClose(t *testing.T) {
	p, err := NewPool(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The pool is not drained: closed must win over a free instance.
	if _, err := p.Hash(context.Background(), [32]byte{}, 0); !errors.Is(err, ErrClosed) {
		t.Fatalf("err = %v, want ErrClosed", err)
	}
}

func TestHashChecksContextBeforeStarting(t *testing.T) {
	p := newTestPool(t, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Hash(ctx, [32]byte{}, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want Canceled", err)
	}
	// Closed wins over a canceled context.
	_ = p.Close(context.Background())
	if _, err := p.Hash(ctx, [32]byte{}, 0); !errors.Is(err, ErrClosed) {
		t.Fatalf("err = %v, want ErrClosed", err)
	}
}

func TestCloseWhileHashing(t *testing.T) {
	p, err := NewPool(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range 50 {
				if _, err := p.Hash(context.Background(), [32]byte{}, uint64(i)); err != nil {
					if !errors.Is(err, ErrClosed) {
						t.Errorf("err = %v, want nil or ErrClosed", err)
					}
					return
				}
			}
		})
	}
	time.Sleep(5 * time.Millisecond)
	if err := p.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
}

func TestPoolSize(t *testing.T) {
	if got := newTestPool(t, 3).Size(); got != 3 {
		t.Fatalf("Size = %d", got)
	}
	if newTestPool(t, 0).Size() < 1 {
		t.Fatal("default size < 1")
	}
}

func BenchmarkHash(b *testing.B) {
	p := newTestPool(b, 1)
	var seed [32]byte
	b.ResetTimer()
	for i := range b.N {
		if _, err := p.Hash(context.Background(), seed, uint64(i)); err != nil {
			b.Fatal(err)
		}
	}
}
