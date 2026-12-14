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
import { BEHAVIOR_SCENARIOS, HEADER_SETS } from "./scenarios.mjs";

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
  // Behavior analysis and agent detection: scripted input, request headers
  // and policies (scenarios.mjs). The original server verdict is recorded.
  for (const sc of BEHAVIOR_SCENARIOS) {
    const ch = await core.generateChallenge(SECRET, {
      format: 2, scope: SCOPE, expiresMs: 600000, ...HASHWX,
      behavior: { requireInteraction: false, ...sc.policy },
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
    const run = await plain.solve(ch.challenges[instrIdx].payload.blob, { scenario: sc.scenario });
    solutions[instrIdx] = run.solution;
    const nowMs = Date.now();
    const headers = HEADER_SETS[sc.headers];
    const seen = new Set();
    const digests = new Set();
    const original = await core.validateChallenge(SECRET, { token: ch.token, solutions }, {
      scope: SCOPE, consumeNonce: (sig) => (seen.has(sig) ? false : (seen.add(sig), true)),
      behaviorReplayCheck: (d) => (digests.has(d) ? true : (digests.add(d), false)),
      request: { headers },
    });
    const fx = {
      name: `behavior-${engine}-${sc.name}`, browser: `${engine} ${plain.version}`, stealth: false, block: false,
      scenario: sc.scenario, headers, behaviorPolicy: ch.behavior === true ? JSON.parse(Buffer.from(ch.token.split(".")[1], "base64url")).bh : null,
      nowMs, token: ch.token, solutions, hashes,
      original: {
        success: original.success, reason: original.reason ?? "", riskFlags: original.riskFlags ?? [],
        behavior: original.behavior ?? null, agent: original.behavior?.agent ?? original.agent ?? null,
      },
    };
    if (fx.original.behavior) delete fx.original.behavior.agent;
    console.log(fx.name, JSON.stringify({ ok: original.success, reason: original.reason, v: original.behavior?.verdict, s: original.behavior?.score, f: original.behavior?.flags, a: fx.original.agent?.name }));
    fixtures.push(fx);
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
