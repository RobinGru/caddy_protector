// Protocol handler for "hashwx". Handler interface (see protocols.js):
//   prepare(challenges, env) -> Promise<ctx>      once per protocol, before solving
//   solve(payload, ctx, onProgress) -> Promise<solution>   solution is sent as-is in solutions[i]
//   dispose(ctx)                                  always called after the flow ends
import { ChallengeError } from "./retry.js";
import { createPool } from "./pool.js";

const MAX_WORKERS = 8;

async function loadWasm(url, signal) {
  if (WebAssembly.compileStreaming) {
    try {
      return await WebAssembly.compileStreaming(fetch(url, { credentials: "same-origin", signal }));
    } catch (err) {
      // Typically a wrong MIME type; retry with the plain bytes below.
      console.warn("compileStreaming failed, falling back:", err);
    }
  }
  const res = await fetch(url, { credentials: "same-origin", signal });
  if (!res.ok) throw new ChallengeError("retryable", `wasm http ${res.status}`);
  return WebAssembly.compile(await res.arrayBuffer());
}

export const hashwx = {
  name: "hashwx",

  // env: {config, workerURL, concurrency}
  async prepare(challenges, env) {
    for (const { payload: p } of challenges) {
      if (!p || typeof p.c !== "string" || !Number.isInteger(p.d) || !Number.isInteger(p.n)) {
        throw new ChallengeError("fatal", "malformed hashwx challenge");
      }
    }
    let module;
    try {
      module = await loadWasm(env.config.wasmURL, env.signal);
    } catch (err) {
      if (err instanceof ChallengeError) throw err;
      throw new ChallengeError("retryable", `wasm: ${err.message}`);
    }
    const size = Math.min(env.concurrency || 2, MAX_WORKERS, challenges.length);
    return { module, pool: createPool(env.workerURL, size) };
  },

  async solve({ c, d, n }, ctx, onProgress) {
    try {
      const res = await ctx.pool.run(
        { module: ctx.module, challenge: { c, d, n } },
        (hashes) => onProgress(Math.min(0.99, hashes / d)),
      );
      return { nonce: res.nonce };
    } catch (err) {
      throw new ChallengeError("retryable", `worker: ${err.message}`);
    }
  },

  dispose(ctx) {
    ctx?.pool.terminate();
  },
};
