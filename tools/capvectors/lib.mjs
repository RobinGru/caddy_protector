// Shared helpers for the capcore cross-implementation vectors.
// Dev tooling only: the Go runtime never executes Node.
import crypto from "node:crypto";
import { importCore } from "./capjs.mjs";

// The package exports map hides hashwx.js, so import it by file URL. It is the
// same module instance index.js uses.
export const core = await import("capjs-core");
export const hashwx = await importCore("hashwx.js");
export const cryptoJs = await importCore("crypto.js");

const U64_MAX = (1n << 64n) - 1n;

export async function hashFor(cHex, n, nonce) {
  const state = await hashwx.hashwxReady();
  const seed = hashwx.hashwxSeed(Buffer.from(cHex, "hex"), nonce / BigInt(n));
  return {
    seedHex: Buffer.from(seed).toString("hex"),
    hash: hashwx.hashwxHash(state, seed, nonce),
  };
}

// Finds the smallest nonce whose hash is <= target (solved=true) or > target
// (solved=false) for one hashwx sub-challenge. Every evaluated nonce is passed
// to record().
export async function findNonce(spec, solved, record) {
  const target = U64_MAX / BigInt(spec.d);
  for (let nonce = 0n; ; nonce++) {
    const { seedHex, hash } = await hashFor(spec.c, spec.n, nonce);
    record?.(seedHex, nonce, hash);
    if (hash <= target === solved) return nonce;
  }
}

export function sha256Solve(spec) {
  for (let nonce = 0; ; nonce++) {
    const h = crypto.createHash("sha256").update(spec.salt + nonce).digest("hex");
    if (h.startsWith(spec.target)) return nonce;
  }
}
