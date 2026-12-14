// Proof (b): challenges minted by the ORIGINAL capjs-core (hashwx +
// instrumentation, level 2) are solved in real Chromium and Firefox and
// validated by the original validateChallenge. The token, the solutions and the
// original verdict are written to internal/capcore/testdata/instr-browser-
// fixtures.json; TestInstrBrowserFixtures redeems them with the Go port and
// requires the same verdict and risk flags.
//
//   node gen-instr-browser.mjs
//
// Needs the browsers in ~/.cache/ms-playwright. Fixtures are not
// deterministic (random scripts, browser state); regenerate only on purpose.
import { writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { createRequire } from "node:module";
import { openBrowser } from "./browser.mjs";
import { core, cryptoJs, findNonce } from "./lib.mjs";

const require = createRequire(import.meta.url);
const coreDir = require.resolve("capjs-core").replace(/index\.js$/, "");
const { verifyInstrumentationResult } = await import(pathToFileURL(coreDir + "instrumentation.js").href);

const SECRET = "browser-fixture-secret-0123456789abcdef";
const SCOPE = "example.com";
const HASHWX = { hashwxDifficulty: 8, hashwxNoncesPerHash: 16, hashwxChallengeCount: 1 };

// name, engine, stealth, block, repeat
const PLAN = [
  ["chromium", "chromium", false, false, 2],
  ["firefox", "firefox", false, false, 2],
  ["chromium", "chromium", false, true, 1],
  ["firefox", "firefox", false, true, 1],
  ["chromium-stealth", "chromium", true, false, 1],
  ["chromium-stealth", "chromium", true, true, 1],
];

const fixtures = [];
for (const engine of ["chromium", "firefox"]) {
  const plain = await openBrowser(engine);
  const stealth = engine === "chromium" ? await openBrowser(engine, { stealth: true }) : null;
  for (const [name, eng, isStealth, block, repeat] of PLAN) {
    if (eng !== engine) continue;
    const br = isStealth ? stealth : plain;
    for (let n = 0; n < repeat; n++) {
      const ch = await core.generateChallenge(SECRET, {
        format: 2, scope: SCOPE, expiresMs: 600000, ...HASHWX,
        instrumentation: { obfuscationLevel: 2, blockAutomatedBrowsers: block },
      });
      const hashes = [];
      const solutions = [];
      let instrIdx = -1;
      for (const [i, c] of ch.challenges.entries()) {
        if (c.protocol === "hashwx") {
          const nonce = await findNonce(c.payload, true, (seed, nonce, hash) => hashes.push({ seed, nonce: String(nonce), hash: String(hash) }));
          solutions.push({ nonce: String(nonce) });
        } else {
          instrIdx = i;
          solutions.push(null);
        }
      }
      const run = await br.solve(ch.challenges[instrIdx].payload.blob);
      solutions[instrIdx] = run.solution;

      const nowMs = Date.now();
      const payload = cryptoJs.jwtVerify(ch.token, SECRET);
      const meta = cryptoJs.decryptGcm(payload.ev, SECRET, "cap:fmt2-v1").expected[instrIdx].instrMeta;
      const verdict = run.solution.instr ? verifyInstrumentationResult(meta, run.solution.instr, nowMs) : null;
      const seen = new Set();
      const original = await core.validateChallenge(SECRET, { token: ch.token, solutions }, {
        scope: SCOPE, consumeNonce: (sig) => (seen.has(sig) ? false : (seen.add(sig), true)),
      });
      const fx = {
        name: `${name}${block ? "-block" : ""}-${n + 1}`, browser: `${engine} ${br.version}`, stealth: isStealth, block,
        nowMs, token: ch.token, solutions, hashes,
        original: { success: original.success, reason: original.reason ?? "", riskFlags: original.riskFlags ?? [] },
        verdict: verdict && { valid: verdict.valid, reason: verdict.reason ?? "", riskFlags: verdict.riskFlags ?? [], blockedBy: verdict.blockedBy ?? [] },
      };
      console.log(fx.name, fx.browser, JSON.stringify(fx.original), JSON.stringify(fx.verdict?.blockedBy));
      fixtures.push(fx);
    }
  }
  await plain.close();
  await stealth?.close();
}

const out = new URL("../../internal/capcore/testdata/instr-browser-fixtures.json", import.meta.url);
writeFileSync(out, JSON.stringify({
  source: "capjs-core 0.1.25 generateChallenge + validateChallenge; instrumentation solved in real browsers (browser.mjs)",
  secret: SECRET, scope: SCOPE, difficulty: 8, count: 1, noncesPerHash: 16, fixtures,
}, null, 1) + "\n");
console.log(`wrote ${fixtures.length} fixtures`);
