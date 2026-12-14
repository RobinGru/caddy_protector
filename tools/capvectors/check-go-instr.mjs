// Proof (a): instrumentation challenges minted by the Go package are solved in
// real Chromium and Firefox (browser.mjs, a faithful copy of the widget
// handshake) and validated by the ORIGINAL capjs-core validateChallenge.
// Usage: node check-go-instr.mjs <go-instr-challenges.json> [--headed]
// The file is written by TestGoMintedInstrumentationForNode when
// CAPCORE_GO_INSTR_OUT is set (see README.md).
import { readFileSync } from "node:fs";
import { openBrowser } from "./browser.mjs";
import { core, findNonce } from "./lib.mjs";

const file = process.argv[2];
if (!file) {
  console.error("usage: node check-go-instr.mjs <go-instr-challenges.json> [--headed]");
  process.exit(2);
}
const headless = !process.argv.includes("--headed");
const { secret, entries } = JSON.parse(readFileSync(file, "utf8"));

let failures = 0;
const check = (name, cond, detail) => {
  console.log(`${cond ? "ok  " : "FAIL"} ${name}${cond ? "" : ` -> ${detail}`}`);
  if (!cond) failures++;
};

for (const engine of ["chromium", "firefox"]) {
  const br = await openBrowser(engine, { headless });
  console.log(`# ${engine} ${br.version} headless=${headless}`);
  for (const e of entries) {
    const ch = e.challenge;
    const tag = `${engine}/${e.name}`;
    const instrIdx = ch.challenges.findIndex((c) => c.protocol === "instrumentation");
    check(`${tag}: instrumentation is the last entry`, instrIdx === ch.challenges.length - 1, JSON.stringify(ch.challenges.map((c) => c.protocol)));

    const solutions = [];
    for (const c of ch.challenges) {
      solutions.push(c.protocol === "hashwx" ? { nonce: String(await findNonce(c.payload, true)) } : null);
    }
    const run = await br.solve(ch.challenges[instrIdx].payload.blob);
    solutions[instrIdx] = run.solution;
    console.log(`  browser result in ${run.ms} ms: ${JSON.stringify(run.solution).slice(0, 120)}`);

    const seen = new Set();
    const opts = { scope: e.scope, consumeNonce: (sig) => (seen.has(sig) ? false : (seen.add(sig), true)) };
    const body = { token: ch.token, solutions };
    let r = await core.validateChallenge(secret, body, opts);
    if (e.block) {
      // Playwright's headless browsers are automation: the script reports
      // {blocked:true}, the original server answers instr_automated_browser.
      check(`${tag}: blocked path`, run.solution.blocked === true && r.success === false && r.reason === "instr_automated_browser", JSON.stringify([run.solution, r]));
    } else {
      check(`${tag}: original accepts the browser solution`, r.success === true && run.solution.instr, JSON.stringify(r));
      console.log(`  original riskFlags: ${JSON.stringify(r.riskFlags)}`);
      r = await core.validateChallenge(secret, body, opts);
      check(`${tag}: replay rejected`, r.reason === "already_redeemed", JSON.stringify(r));

      // Mutations of the browser result must be rejected by the original.
      const mutated = (fn) => {
        const s = structuredClone(solutions);
        fn(s[instrIdx].instr);
        return s;
      };
      const mutations = {
        "tampered d": (i) => { i.d = i.d.replace('"v":1', '"v":2'); },
        "tampered state": (i) => { const k = Object.keys(i.state)[0]; i.state[k] += 1; },
        "wrong id": (i) => { i.i = "0".repeat(32); },
      };
      for (const [name, fn] of Object.entries(mutations)) {
        const store = new Set();
        const res = await core.validateChallenge(secret, { token: ch.token, solutions: mutated(fn) }, {
          scope: e.scope, consumeNonce: (sig) => (store.has(sig) ? false : (store.add(sig), true)),
        });
        check(`${tag}: original rejects ${name}`, res.success === false && /^(failed_challenge|id_mismatch)$/.test(res.reason), JSON.stringify(res));
      }
    }
  }
  await br.close();
}
console.log(failures === 0 ? "ALL OK" : `${failures} FAILED`);
process.exit(failures === 0 ? 0 : 1);
