// Validates challenges minted by the Go package with the ORIGINAL capjs-core.
// Usage: node check-go.mjs <go-challenges.json>
// The file is written by TestGoMintedChallengesForNode when
// CAPCORE_GO_VECTORS_OUT is set (see README.md).
import { readFileSync } from "node:fs";
import { core, findNonce } from "./lib.mjs";

const file = process.argv[2];
if (!file) {
  console.error("usage: node check-go.mjs <go-challenges.json>");
  process.exit(2);
}
const { secret, entries } = JSON.parse(readFileSync(file, "utf8"));

let failures = 0;
const check = (name, cond, detail) => {
  console.log(`${cond ? "ok  " : "FAIL"} ${name}${cond ? "" : ` -> ${detail}`}`);
  if (!cond) failures++;
};

for (const e of entries) {
  const ch = e.challenge;
  const shapeOk =
    ch.format === 2 && typeof ch.token === "string" && typeof ch.expires === "number" &&
    ch.challenges.every((c) => c.protocol === "hashwx" && /^[0-9a-f]{64}$/.test(c.payload.c));
  check(`${e.name}: shape`, shapeOk, JSON.stringify(ch).slice(0, 200));

  const solutions = [];
  for (const c of ch.challenges) {
    solutions.push({ nonce: String(await findNonce(c.payload, true)) });
  }
  const seen = new Set();
  const opts = { scope: e.scope, consumeNonce: (sig) => (seen.has(sig) ? false : (seen.add(sig), true)) };
  const body = { token: ch.token, solutions };

  let r = await core.validateChallenge(secret, body, opts);
  check(`${e.name}: original accepts Go token`, r.success === true, JSON.stringify(r));
  r = await core.validateChallenge(secret, body, opts);
  check(`${e.name}: original reports replay`, r.reason === "already_redeemed", JSON.stringify(r));

  const wrong = e.scope === "" ? "x.example" : "other.example";
  r = await core.validateChallenge(secret, body, { ...opts, scope: wrong, consumeNonce: undefined });
  check(`${e.name}: original rejects other scope`, r.reason === "scope_mismatch", JSON.stringify(r));
  r = await core.validateChallenge(secret + "x", body, { scope: e.scope });
  check(`${e.name}: original rejects wrong secret`, r.reason === "invalid_token", JSON.stringify(r));
}
console.log(failures === 0 ? "ALL OK" : `${failures} FAILED`);
process.exit(failures === 0 ? 0 : 1);
