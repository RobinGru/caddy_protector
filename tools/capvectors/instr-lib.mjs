// Shared helpers for the instrumentation vector generators (gen-canon, gen-detect,
// gen-verify). Dev tooling only: the Go runtime never executes Node.
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
const coreDir = require.resolve("capjs-core").replace(/index\.js$/, "");

// The package exports map hides these modules, so import them by file URL.
export const instr = await import(pathToFileURL(coreDir + "instrumentation.js").href);
export const detect = await import(pathToFileURL(coreDir + "detect.js").href);

// Deterministic PRNG (mulberry32) so regenerated vectors are stable.
export function rng(seed) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    int: (lo, hi) => lo + Math.floor(next() * (hi - lo + 1)),
    pick: (list) => list[Math.floor(next() * list.length)],
    chance: (p) => next() < p,
  };
}

// Object with canonical key order (what a verified payload looks like in JS).
export const canonicalClone = (v) => JSON.parse(JSON.stringify(instr.canonicalize(v)));

// parseBound() of upstream (not exported).
const UNSAFE = new Set(["__proto__", "constructor", "prototype"]);
export function parseBoundRef(serialized) {
  try {
    let unsafe = false;
    const parsed = JSON.parse(serialized, (k, v) => {
      if (UNSAFE.has(k)) unsafe = true;
      return v;
    });
    const plain = !!parsed && typeof parsed === "object" && !Array.isArray(parsed);
    if (unsafe || !plain) return null;
    if (instr.serializeBound(parsed) !== serialized) return null;
    return parsed;
  } catch {
    return null;
  }
}

// sealedInstrMeta() of upstream for level-2 instrumentation without behavior.
export function sealedMeta(g, expires) {
  return {
    id: g.id,
    iat: g.iat,
    vars: g.vars,
    binding: g.binding,
    blockAutomatedBrowsers: g.blockAutomatedBrowsers === true,
    blockAutomatedInteractions: false,
    detectAutomatedInteractions: false,
    behavior: false,
    behaviorEnforced: false,
    expires,
  };
}
