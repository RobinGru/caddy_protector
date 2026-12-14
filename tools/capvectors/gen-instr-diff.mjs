// Writes internal/capcore/testdata/instr-gen-golden.json: the ORIGINAL
// generateInstrumentation (capjs-core 0.1.25, level 2) run against a seeded
// stream of Math.random / crypto.randomBytes / crypto.randomInt / Date.now.
// internal/capcore/instr_gen_test.go feeds the same stream to the Go generator
// and requires an identical inflated script (full text for one case, sha256
// for all), identical binding values and an identical number of draws.
//
//   node gen-instr-diff.mjs
import crypto from "node:crypto";
import { writeFileSync } from "node:fs";
import module from "node:module";
import { pathToFileURL } from "node:url";
import { inflateRawSync } from "node:zlib";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const coreDir = require.resolve("capjs-core").replace(/index\.js$/, "");

// SplitMix64, identical to streamRand in instr_gen_test.go: one draw per
// Math.random(), per randomInt() and per 8 bytes of randomBytes().
const M64 = (1n << 64n) - 1n;
let state = 0n;
let draws = 0;
function next() {
  draws++;
  state = (state + 0x9e3779b97f4a7c15n) & M64;
  let z = state;
  z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & M64;
  z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & M64;
  return z ^ (z >> 31n);
}
const NOW = 1_700_000_000_000;
Math.random = () => Number(next() >> 11n) / 2 ** 53;
Date.now = () => NOW;
crypto.randomInt = (min, max) => Number(BigInt(min) + (next() % BigInt(max - min)));
crypto.randomBytes = (n) => {
  const out = Buffer.alloc(Math.ceil(n / 8) * 8);
  for (let i = 0; i < out.length; i += 8) out.writeBigUInt64LE(next(), i);
  return out.subarray(0, n);
};
module.syncBuiltinESMExports();

const { generateInstrumentation } = await import(pathToFileURL(coreDir + "instrumentation.js").href);

const SEEDS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
const FULL_TEXT = new Set(["2:true:false", "3:false:true", "4:true:true"]);
const cases = [];
for (const seed of SEEDS) {
  for (const behavior of [false, true])
  for (const block of [false, true]) {
    state = BigInt(seed);
    draws = 0;
    const r = await generateInstrumentation({ obfuscationLevel: 2, blockAutomatedBrowsers: block, behavior, ttlMs: 600000 });
    const script = inflateRawSync(Buffer.from(r.instrumentation, "base64")).toString("utf8");
    const c = {
      seed, block, behavior, draws, id: r.id, iat: r.iat, expires: r.expires, vars: r.vars, binding: r.binding,
      scriptLength: script.length, scriptSha256: crypto.createHash("sha256").update(script, "utf8").digest("hex"),
    };
    if (FULL_TEXT.has(`${seed}:${block}:${behavior}`)) c.script = script;
    cases.push(c);
  }
}
const out = new URL("../../internal/capcore/testdata/instr-gen-golden.json", import.meta.url);
writeFileSync(out, JSON.stringify({ source: "capjs-core 0.1.25 generateInstrumentation, level 2", nowMs: NOW, cases }, null, 1) + "\n");
console.log(`wrote ${cases.length} cases`);
