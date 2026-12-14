// Package hashwx executes the original hashwx.wasm module (tevador/hashwx,
// LGPL-3.0) in pure Go using wazero, exactly as capjs-core does in
// interpreted mode (hashwx_alloc(0)).
package hashwx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"sync"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	embedded "github.com/RobinGru/caddy_protector/v2/third_party/hashwx"
)

const (
	wasmSHA256   = "b1a0dbb3ef444d3c7069e0a5e0a0273ffa4cf8fef62cbbe43761c02f7cd6aff5"
	seedSize     = 32
	interpreted  = 0 // HASHWX_INTERPRETED in capjs-core
	errPrefix    = "hashwx: "
	closedErrMsg = "pool closed"
)

// ErrClosed is returned by Hash after Close.
var ErrClosed = errors.New(errPrefix + closedErrMsg)

// WASM returns the embedded original hashwx.wasm bytes (served to browsers too).
// The returned slice must not be modified.
func WASM() []byte { return embedded.WASM }

func verifyPin() error {
	sum := sha256.Sum256(embedded.WASM)
	if got := hex.EncodeToString(sum[:]); got != wasmSHA256 {
		return fmt.Errorf("%sembedded hashwx.wasm checksum mismatch: got %s, want %s", errPrefix, got, wasmSHA256)
	}
	return nil
}

type instance struct {
	mod     api.Module
	mem     api.Memory
	make    api.Function
	exec    api.Function
	ctx     uint64
	seedPtr uint32
}

// Pool executes hashwx.wasm with a bounded number of instances.
type Pool struct {
	rt        wazero.Runtime
	free      chan *instance
	size      int
	closeOnce sync.Once
	closed    chan struct{}
	closeErr  error
}

// NewPool compiles the module once and instantiates size instances
// (size <= 0 means runtime.GOMAXPROCS(0)). It uses wazero's default runtime
// configuration, which selects the optimizing compiler where supported and
// falls back to the interpreter elsewhere.
func NewPool(ctx context.Context, size int) (*Pool, error) {
	if err := verifyPin(); err != nil {
		return nil, err
	}
	if size <= 0 {
		size = runtime.GOMAXPROCS(0)
	}
	rt := wazero.NewRuntime(ctx)
	p := &Pool{rt: rt, free: make(chan *instance, size), size: size, closed: make(chan struct{})}
	fail := func(err error) (*Pool, error) {
		_ = rt.Close(ctx)
		return nil, err
	}
	compiled, err := rt.CompileModule(ctx, embedded.WASM)
	if err != nil {
		return fail(fmt.Errorf("%scompile: %w", errPrefix, err))
	}
	cfg := wazero.NewModuleConfig().WithName("").WithStartFunctions("_initialize")
	for range size {
		mod, err := rt.InstantiateModule(ctx, compiled, cfg)
		if err != nil {
			return fail(fmt.Errorf("%sinstantiate: %w", errPrefix, err))
		}
		inst, err := newInstance(ctx, mod)
		if err != nil {
			return fail(err)
		}
		p.free <- inst
	}
	return p, nil
}

func newInstance(ctx context.Context, mod api.Module) (*instance, error) {
	inst := &instance{
		mod:  mod,
		mem:  mod.Memory(),
		make: mod.ExportedFunction("hashwx_make"),
		exec: mod.ExportedFunction("hashwx_exec"),
	}
	alloc := mod.ExportedFunction("hashwx_alloc")
	seed := mod.ExportedFunction("hashwx_seed")
	if inst.mem == nil || inst.make == nil || inst.exec == nil || alloc == nil || seed == nil {
		return nil, errors.New(errPrefix + "module is missing required exports")
	}
	res, err := alloc.Call(ctx, interpreted)
	if err != nil {
		return nil, fmt.Errorf("%shashwx_alloc: %w", errPrefix, err)
	}
	// capjs-core treats ctx <= 0 (as i32) as failure.
	if api.DecodeI32(res[0]) <= 0 {
		return nil, errors.New(errPrefix + "hashwx_alloc failed")
	}
	inst.ctx = res[0]
	res, err = seed.Call(ctx, inst.ctx)
	if err != nil {
		return nil, fmt.Errorf("%shashwx_seed: %w", errPrefix, err)
	}
	inst.seedPtr = api.DecodeU32(res[0])
	return inst, nil
}

// Hash computes hashwx_exec(hashwx_make(seed), nonce). It blocks until an
// instance is free or ctx is done.
func (p *Pool) Hash(ctx context.Context, seed [32]byte, nonce uint64) (uint64, error) {
	var inst *instance
	select {
	case inst = <-p.free:
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-p.closed:
		return 0, ErrClosed
	}
	// The instance is always returned: seed and nonce are rewritten on every
	// call, so a failed call (e.g. ctx cancellation) leaves no state behind.
	defer func() { p.free <- inst }()

	if !inst.mem.Write(inst.seedPtr, seed[:]) {
		return 0, errors.New(errPrefix + "seed write out of range")
	}
	if _, err := inst.make.Call(ctx, inst.ctx, uint64(inst.seedPtr)); err != nil {
		return 0, fmt.Errorf("%shashwx_make: %w", errPrefix, err)
	}
	res, err := inst.exec.Call(ctx, inst.ctx, nonce)
	if err != nil {
		return 0, fmt.Errorf("%shashwx_exec: %w", errPrefix, err)
	}
	return res[0], nil
}

// Size returns the number of instances in the pool.
func (p *Pool) Size() int { return p.size }

// Close releases all instances and the runtime. Hash calls in flight finish
// first only if they already hold an instance; Close itself does not wait.
func (p *Pool) Close(ctx context.Context) error {
	p.closeOnce.Do(func() {
		close(p.closed)
		p.closeErr = p.rt.Close(ctx)
	})
	return p.closeErr
}
