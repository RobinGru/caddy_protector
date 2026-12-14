// Pure HashWX solver (no DOM, no worker globals): shared by worker.js and the
// Node tests.
//
// Algorithm (Cap format 2, protocol "hashwx"):
//   target = (2^64 - 1) / d                         (integer division)
//   for block = 0, 1, 2, ...:
//     seed = SHA-256(c(32 bytes) || u64le(block))
//     for nonce in [block*n, block*n + n):
//       if hashwx_exec(hashwx_make(seed), nonce) <= target (unsigned u64): solved
// The server recomputes block = floor(nonce / n), so any hit is valid.
import { sha256Short } from "./sha256.js";

const PROGRESS_EVERY = 4096;

function hexToBytes(hex) {
  if (!/^[0-9a-f]{64}$/i.test(hex)) throw new Error("malformed challenge");
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

// Instantiates hashwx.wasm. JIT mode (hashwx_alloc(1)) emits a small wasm
// module per seed and is much faster; interpreted mode (0) is the fallback.
function createRuntime(module, allowJIT) {
  const w = new WebAssembly.Instance(module, {}).exports;
  if (w._initialize) w._initialize();
  let compiled = allowJIT;
  let ctx = allowJIT ? w.hashwx_alloc(1) : -1;
  if (ctx === -1 || ctx === 0) {
    compiled = false;
    ctx = w.hashwx_alloc(0);
  }
  if (ctx <= 0) throw new Error("hashwx_alloc failed");
  return {
    w, ctx, compiled,
    seedPtr: w.hashwx_seed(ctx),
    regPtr: compiled ? w.hashwx_registers(ctx) : 0,
    memPtr: compiled ? w.hashwx_memory(ctx) : 0,
  };
}

// Solves one sub-challenge {c, d, n}; returns the nonce as a decimal string.
// onProgress(hashesSoFar) is called periodically and synchronously.
// allowJIT=false forces interpreted mode (used by tests).
export function solveHashwx(module, { c, d, n }, onProgress, allowJIT = true) {
  if (!Number.isInteger(d) || d < 1 || !Number.isInteger(n) || n < 1) {
    throw new Error("malformed challenge");
  }
  const target = ((1n << 64n) - 1n) / BigInt(d);
  const { w, ctx, compiled, seedPtr, regPtr, memPtr } = createRuntime(module, allowJIT);
  const seedInput = new Uint8Array(40);
  seedInput.set(hexToBytes(c), 0);
  const seedView = new DataView(seedInput.buffer);
  const bigN = BigInt(n);
  let hashes = 0;

  for (let block = 0; ; block++) {
    seedView.setBigUint64(32, BigInt(block), true);
    new Uint8Array(w.memory.buffer, seedPtr, 32).set(sha256Short(seedInput));
    w.hashwx_make(ctx, seedPtr);

    let exec = null;
    if (compiled) {
      const code = new Uint8Array(
        w.memory.buffer, w.hashwx_module(ctx), w.hashwx_module_size(ctx),
      ).slice();
      exec = new WebAssembly.Instance(new WebAssembly.Module(code), {
        env: { memory: w.memory },
      }).exports.exec;
    }

    const base = BigInt(block) * bigN;
    for (let k = 0n; k < bigN; k++) {
      const nonce = base + k;
      let hash;
      if (compiled) {
        w.hashwx_exec_begin(ctx, nonce);
        exec(regPtr, memPtr);
        hash = BigInt.asUintN(64, w.hashwx_exec_final(ctx));
      } else {
        hash = BigInt.asUintN(64, w.hashwx_exec(ctx, nonce));
      }
      hashes++;
      if (hash <= target) return nonce.toString();
      if (onProgress && hashes % PROGRESS_EVERY === 0) onProgress(hashes);
    }
  }
}
