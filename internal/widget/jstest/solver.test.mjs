// Verifies that the widget solver produces solutions accepted by the ORIGINAL
// capjs-core validateChallenge (format 2, protocol hashwx).
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { test } from "node:test";
import { generateChallenge, validateChallenge } from "capjs-core";
import { sha256Short } from "../assets/sha256.js";
import { solveHashwx } from "../assets/solver.js";

const wasmPath = new URL("hashwx.wasm", pathToFileURL(createRequire(import.meta.url).resolve("capjs-core")));
const module = await WebAssembly.compile(readFileSync(wasmPath));
const secret = "0123456789abcdef0123456789abcdef";

test("sha256Short matches node:crypto", () => {
  for (const len of [0, 1, 40, 55]) {
    const msg = Uint8Array.from({ length: len }, (_, i) => (i * 7 + 3) & 255);
    assert.deepEqual(Buffer.from(sha256Short(msg)), createHash("sha256").update(msg).digest());
  }
  assert.throws(() => sha256Short(new Uint8Array(56)), RangeError);
});

for (const [name, allowJIT, opts] of [
  ["JIT, several blocks", true, { hashwxDifficulty: 4000, hashwxNoncesPerHash: 256, hashwxChallengeCount: 4 }],
  ["interpreted, several blocks", false, { hashwxDifficulty: 2000, hashwxNoncesPerHash: 128, hashwxChallengeCount: 4 }],
  ["JIT, default block size", true, { hashwxDifficulty: 20000 }],
]) {
  test(`validateChallenge accepts solutions: ${name}`, async () => {
    const ch = await generateChallenge(secret, { format: 2, ...opts, scope: "example.test" });
    assert.equal(ch.format, 2);
    const solutions = ch.challenges.map((c) => {
      assert.equal(c.protocol, "hashwx");
      return { nonce: solveHashwx(module, c.payload, null, allowJIT) };
    });
    for (const s of solutions) assert.match(s.nonce, /^[0-9]+$/);
    const ok = await validateChallenge(secret, { token: ch.token, solutions }, { scope: "example.test" });
    assert.equal(ok.success, true, JSON.stringify(ok));

    // Negative control: a wrong nonce must be rejected by the original.
    const bad = solutions.map((s, i) => (i === 0 ? { nonce: String(BigInt(s.nonce) + 1n) } : s));
    const res = await validateChallenge(secret, { token: ch.token, solutions: bad }, { scope: "example.test" });
    assert.equal(res.success, false);
  });
}
