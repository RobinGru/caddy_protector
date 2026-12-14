// Writes internal/capcore/testdata/instr-verify-vectors.json: (meta, payload, now) -> verdict triples
// from the ORIGINAL verifyInstrumentationResult of capjs-core 0.1.25. Valid payloads are recorded from
// real browsers (record-instr.mjs) or built the way the client script builds them (state/d from
// boundValues); tampered variants follow.
// Run: node gen-verify.mjs [--record rec.json]   (without --record the stored recordings are reused)
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { instr, rng } from "./instr-lib.mjs";

const outFile = fileURLToPath(new URL("../../internal/capcore/testdata/instr-verify-vectors.json", import.meta.url));
const ri = process.argv.indexOf("--record");
let recs;
if (ri > 0) {
  recs = JSON.parse(readFileSync(process.argv[ri + 1], "utf8"))
    .filter((e) => !e.block && e.out.result)
    .map((e) => ({ browser: e.browser, meta: e.meta, payload: e.out.result, now: e.now }));
} else {
  recs = JSON.parse(readFileSync(outFile, "utf8")).recorded;
}
const clone = (v) => JSON.parse(JSON.stringify(v));

// hash over the checks list (ids, passed, detail, gating) shared with the Go test
const checksHash = (checks) =>
  createHash("sha256").update(checks.map((c) => [c.id, c.passed, c.detail, c.gating].join("\x1f")).join("\x1e")).digest("hex");

const r = rng(0x7e51f1);
const vectors = [];
// {"$repeat":[s,n]} as payload.d stands for s repeated n times (kept compact in the file).
const expand = (p) => (p && p.d && p.d.$repeat ? { ...p, d: p.d.$repeat[0].repeat(p.d.$repeat[1]) } : p);
const add = (name, meta, payload, now, extra = {}) => {
  const v = instr.verifyInstrumentationResult(meta === undefined ? undefined : clone(meta), payload === undefined ? undefined : clone(expand(payload)), now);
  vectors.push({
    name, meta, payload, now, ...extra,
    valid: v.valid, reason: v.reason ?? null, riskFlags: v.riskFlags ?? null, blockedBy: v.blockedBy ?? null,
    checks: v.checks ? checksHash(v.checks) : null,
  });
  return v;
};

// state/d the way the client script computes them
function build(meta, data, serialized) {
  const d = serialized ?? instr.serializeBound(data);
  const values = instr.boundValues(meta.binding, d);
  const state = {};
  meta.vars.forEach((v, i) => (state[v] = values[i]));
  return { i: meta.id, state, d };
}

// 1. recorded real browser runs, original verdicts
for (const e of recs) add(`recorded-${e.browser}`, e.meta, e.payload, e.now);
const chrome = recs.find((e) => e.browser === "chromium-new-headless");
const ff = recs.find((e) => e.browser === "firefox");
const meta0 = chrome.meta;
const data0 = JSON.parse(chrome.payload.d);
// Built payloads use a slimmed signals object to keep the vector file small.
const SG_KEEP = ["mathRandom", "nodeProcess", "automationMarkers", "frameWebdriver", "userAgent"];
data0.p.sg = Object.fromEntries(Object.entries(data0.p.sg).filter(([k]) => SG_KEEP.includes(k)));
for (const k of ["mainNav", "workerNav"]) for (const f of ["gl", "tz"]) if (typeof data0.p[k][f] === "string") data0.p[k][f] = data0.p[k][f].slice(0, 12);
delete data0.p.glsh; delete data0.p.em; delete data0.p.pdfViewerEnabled; delete data0.p.plugins.length;
const now0 = chrome.now;

// 2. meta flag variants on every recording
for (const e of recs.filter((x) => ["chromium-new-headless", "firefox"].includes(x.browser))) {
  for (const [label, patch] of [
    ["block", { blockAutomatedBrowsers: true }],
    ["nowasm", { noWasm: true }],
    ["behavior", { behavior: true }],
    ["behavior-lax", { behavior: true, behaviorEnforced: false }],
    ["detect-ia", { detectAutomatedInteractions: true }],
    ["block-ia", { blockAutomatedInteractions: true, detectAutomatedInteractions: true }],
  ]) add(`recorded-${e.browser}-${label}`, { ...e.meta, ...patch }, e.payload, e.now);
}
add("meta-no-iat", (({ iat, ...m }) => m)(meta0), chrome.payload, now0);
add("meta-no-expires", (({ expires, ...m }) => m)(meta0), chrome.payload, now0);
add("meta-short-expires", { ...meta0, expires: meta0.iat + 1 }, chrome.payload, now0);
add("clock-behind", meta0, chrome.payload, meta0.iat - 100000);
add("clock-edge-5000", meta0, chrome.payload, meta0.iat + data0.el - 5000);
add("clock-edge-5001", meta0, chrome.payload, meta0.iat + data0.el - 5001);
add("clock-ahead", meta0, chrome.payload, meta0.iat + 10 ** 9);

// 3. meta / payload shape
const P0 = build(meta0, { ...data0, el: 1500 });
for (const m of [undefined, null, [], "x", 5]) add(`meta-${JSON.stringify(m) ?? "undefined"}`, m, P0, now0);
for (const p of [undefined, null, [], "x", 5]) add(`payload-${JSON.stringify(p) ?? "undefined"}`, meta0, p, now0);
add("id-mismatch", meta0, { ...P0, i: "x" }, now0);
add("id-missing", meta0, (({ i, ...p }) => p)(P0), now0);
add("id-number", meta0, { ...P0, i: 5 }, now0);
for (const s of [undefined, null, [], "x", 5]) add(`state-${JSON.stringify(s) ?? "undefined"}`, meta0, { ...P0, state: s }, now0);
add("vars-missing", (({ vars, ...m }) => m)(meta0), P0, now0);
add("vars-null", { ...meta0, vars: null }, P0, now0);
add("vars-empty", { ...meta0, vars: [] }, P0, now0);
add("extra-key", meta0, { ...P0, x: 1 }, now0);
add("legacy-keys", meta0, { ...P0, vp: 1, p: 2, ts: 3 }, now0);
const v0 = meta0.vars[0];
add("state-extra", meta0, { ...P0, state: { ...P0.state, zz: 1 } }, now0);
add("state-missing-var", meta0, { ...P0, state: Object.fromEntries(Object.entries(P0.state).slice(1)) }, now0);
add("state-renamed", meta0, { ...P0, state: Object.fromEntries(Object.entries(P0.state).map(([k, v], i) => [i ? k : "q" + k, v])) }, now0);
for (const delta of [1, -1, 0.5]) add(`state-off-${delta}`, meta0, { ...P0, state: { ...P0.state, [v0]: P0.state[v0] + delta } }, now0);
add("state-string", meta0, { ...P0, state: { ...P0.state, [v0]: String(P0.state[v0]) } }, now0);
add("state-null", meta0, { ...P0, state: { ...P0.state, [v0]: null } }, now0);
add("state-float-int", meta0, { ...P0, state: { ...P0.state, [v0]: P0.state[v0] + 0.0 } }, now0);
for (const d of [undefined, null, 5, [], {}]) add(`d-${JSON.stringify(d) ?? "undefined"}`, meta0, { ...P0, d }, now0);
add("d-oversized", meta0, { ...P0, d: { $repeat: ["x", 65537] } }, now0);
add("d-limit-65536", meta0, { ...P0, d: { $repeat: ["x", 65536] } }, now0);
add("d-limit-65537-supplementary", meta0, { ...P0, d: { $repeat: ["\u{1F600}", 32769] } }, now0);
add("d-limit-supplementary-65536", meta0, { ...P0, d: { $repeat: ["\u{1F600}", 32768] } }, now0);
add("d-tampered-char", meta0, { ...P0, d: P0.d.replace('"ag"', '"aG"') }, now0);
add("no-binding-legacy", (({ binding, ...m }) => ({ ...m, expectedVals: [100001, 100002, 100003, 100004] }))(meta0), { i: meta0.id, state: Object.fromEntries(meta0.vars.map((v, i) => [v, 100001 + i])) }, now0);
add("no-binding-legacy-block", (({ binding, ...m }) => ({ ...m, expectedVals: [1, 2, 3, 4], blockAutomatedBrowsers: true }))(meta0), { i: meta0.id, state: Object.fromEntries(meta0.vars.map((v, i) => [v, 1 + i])) }, now0);
add("no-binding-legacy-behavior", (({ binding, ...m }) => ({ ...m, expectedVals: [1, 2, 3, 4], behavior: true }))(meta0), { i: meta0.id, state: Object.fromEntries(meta0.vars.map((v, i) => [v, 1 + i])) }, now0);
add("no-binding-no-expected", (({ binding, ...m }) => m)(meta0), P0, now0);

// 4. built payloads: bound-data variants. `ok` data is accepted by the original.
const el0 = 1500;
const tnow = meta0.iat + el0 + 100;
const mk = (name, mutate, metaPatch = {}, { now = tnow, serialized } = {}) => {
  const data = clone(data0);
  data.el = el0;
  const d = mutate ? mutate(data) ?? data : data;
  const meta = { ...meta0, ...metaPatch };
  const text = typeof serialized === "function" ? serialized(d) : undefined;
  add(name, meta, build(meta, d, text), now);
};
mk("built-ok");
mk("built-ok-block", null, { blockAutomatedBrowsers: true });
for (const [name, fn] of [
  ["ce-1", (d) => { d.ce = 1; }], ["ce-2", (d) => { d.ce = 2; }], ["ce-3", (d) => { d.ce = 3; }], ["ce-str", (d) => { d.ce = "1"; }], ["ce-null", (d) => { d.ce = null; }],
  ["wa-0", (d) => { d.wa = 0; }], ["wa-1", (d) => { d.wa = 1; }], ["wa-2", (d) => { d.wa = 2; }],
  ["hp-null", (d) => { d.hp = null; }], ["hp-missing", (d) => { delete d.hp; }], ["hp-array", (d) => { d.hp = []; }],
  ["p-null", (d) => { d.p = null; }], ["p-missing", (d) => { delete d.p; }], ["p-array", (d) => { d.p = [1]; }], ["p-empty", (d) => { d.p = {}; }],
  ["vp-null", (d) => { d.vp = null; }], ["vp-missing", (d) => { delete d.vp; }], ["vp-bad", (d) => { d.vp = [1, "a"]; }], ["vp-three", (d) => { d.vp = [1, 2, 3]; }], ["vp-pair", (d) => { d.vp = [1280, 720]; }],
  ["ia-missing", (d) => { delete d.ia; }], ["ia-ok", (d) => { d.ia = [0, 0]; }], ["ia-clicks", (d) => { d.ia = [3, 0]; }], ["ia-keys", (d) => { d.ia = [0, 9]; }],
  ["ia-big", (d) => { d.ia = [0, 256]; }], ["ia-float", (d) => { d.ia = [0.5, 1]; }], ["ia-len", (d) => { d.ia = [0, 1, 2]; }],
  ["bh-missing", (d) => { delete d.bh; }], ["bh-obj", (d) => { d.bh = { n: [1, 1, 1, 1, 1, 1, 9], a: { tr: 1, k: 0 } }; }], ["bh-array", (d) => { d.bh = []; }],
  ["lw-1", (d) => { d.lw = 1; d.ia = null; d.bh = null; }], ["lw-ia", (d) => { d.lw = 1; d.ia = [0, 0]; }], ["lw-2", (d) => { d.lw = 2; }],
  ["is-1", (d) => { d.is = 1; d.ia = null; d.bh = null; d.hp = null; }], ["is-1-hp", (d) => { d.is = 1; d.ia = null; d.bh = null; }], ["is-lw", (d) => { d.is = 1; d.lw = 1; d.ia = null; d.bh = null; d.hp = null; }],
  ["ag-auto", (d) => { d.ag = ["automation"]; }], ["ag-cdp-shadow", (d) => { d.ag = ["cdp_trap", "shadow_patched"]; }], ["ag-empty", (d) => { d.ag = []; }],
  ["ag-unsorted", (d) => { d.ag = ["b", "a"]; }], ["ag-dup", (d) => { d.ag = ["a", "a"]; }], ["ag-upper", (d) => { d.ag = ["A"]; }], ["ag-empty-str", (d) => { d.ag = [""]; }],
  ["ag-long", (d) => { d.ag = ["a".repeat(25)]; }], ["ag-24", (d) => { d.ag = ["a".repeat(24)]; }], ["ag-33", (d) => { d.ag = Array.from({ length: 33 }, (_, i) => "a" + String.fromCharCode(97 + (i % 26)) + "x".repeat(Math.floor(i / 26)) ).sort(); }],
  ["ag-num", (d) => { d.ag = [1]; }], ["ag-missing", (d) => { delete d.ag; }], ["ag-null", (d) => { d.ag = null; }], ["ag-nl", (d) => { d.ag = ["a\n"]; }],
  ["unknown-key", (d) => { d.zz = 1; }], ["v-2", (d) => { d.v = 2; }], ["v-str", (d) => { d.v = "1"; }], ["v-missing", (d) => { delete d.v; }],
  ["el-negative", (d) => { d.el = -1; }], ["el-float", (d) => { d.el = 1.5; }], ["el-str", (d) => { d.el = "5"; }], ["el-missing", (d) => { delete d.el; }], ["el-0", (d) => { d.el = 0; }],
  ["el-future", (d) => { d.el = 10 ** 9; }], ["el-big", (d) => { d.el = 610000; }], ["el-edge", (d) => { d.el = 605000; }], ["el-edge+1", (d) => { d.el = 605001; }],
  ["hp-brands-num", (d) => { d.hp.nav = { brands: 5 }; }], ["hp-nav-str", (d) => { d.hp.nav = "x"; }], ["hp-nav-null", (d) => { d.hp.nav = null; }],
  ["mainnav-brands-bad", (d) => { d.p.mainNav.brands = []; }], ["mainnav-str", (d) => { d.p.mainNav = "x"; }],
  ["ua-bad", (d) => { d.p.ua = 5; }], ["ua-null", (d) => { d.p.ua = null; }], ["webdriver-bad", (d) => { d.p.webdriver = 1; }], ["webdriver-false", (d) => { d.p.webdriver = false; }], ["webdriver-missing", (d) => { delete d.p.webdriver; }],
  ["uadata-brands-ok", (d) => { d.p.uaData = { brands: ["a", "b"] }; }], ["uadata-brands-mixed", (d) => { d.p.uaData = { brands: ["a", 1] }; }], ["uadata-brands-str", (d) => { d.p.uaData = { brands: "a" }; }],
  ["langs-ok", (d) => { d.p.langs = [2, true]; }], ["langs-short", (d) => { d.p.langs = [2]; }], ["langs-str", (d) => { d.p.langs = ["a", true]; }], ["langs-obj", (d) => { d.p.langs = {}; }], ["langs-null", (d) => { d.p.langs = null; }],
  ["unsafe-proto", (d) => { d.p["__proto__"] = 1; }], ["unsafe-ctor", (d) => { d.p.sg = { constructor: 1 }; }], ["unsafe-prototype", (d) => { d.hp.x = { prototype: 0 }; }],
  ["numeric-keys", (d) => { d.p.tamper = { 10: true, 2: true, 1: true, b: true, a: false }; }], ["numeric-keys-big", (d) => { d.p.tamper = { 4294967294: false, 4294967295: false, 0: false, "01": false }; }],
  ["unicode-keys", (d) => { d.p.tamper = { "é": false, "日": false, "\u{10000}": false, "￿": false, "": false }; }],
  ["lone-surrogate", (d) => { d.p.tamper = { "\ud800": false, x: "\udc00" }; }],
  ["escapes", (d) => { d.p.ua = "a\"b\\c\n\t\u0001\u007f </script>&"; }],
  ["neg-zero", (d) => { d.p.maxTouchPoints = -0; }], ["big-num", (d) => { d.p.fm = 1e21; d.p.tzo = 1e-7; d.p.nl = 2 ** 60; }],
]) mk(`built-${name}`, (d) => { fn(d); });
for (const [name, patch, fn] of [
  ["block-hp-null", { blockAutomatedBrowsers: true }, (d) => { d.hp = null; }],
  ["block-p-null", { blockAutomatedBrowsers: true }, (d) => { d.p = null; }],
  ["block-is", { blockAutomatedBrowsers: true }, (d) => { d.is = 1; d.ia = null; d.bh = null; d.hp = null; }],
  ["block-lw", { blockAutomatedBrowsers: true }, (d) => { d.lw = 1; d.ia = null; d.bh = null; d.hp = null; }],
  ["nowasm-ok", { noWasm: true }, (d) => { d.wa = 0; }], ["nowasm-wa1", { noWasm: true }, (d) => { d.wa = 1; }], ["nowasm-missing", { noWasm: true }, () => {}],
  ["behavior-bh-null", { behavior: true }, () => {}], ["behavior-lw", { behavior: true, behaviorEnforced: true }, (d) => { d.lw = 1; d.ia = null; d.bh = null; }],
  ["behavior-lw-lax", { behavior: true, behaviorEnforced: false }, (d) => { d.lw = 1; d.ia = null; d.bh = null; }],
  ["behavior-is-hp-null", { behavior: true, behaviorEnforced: true }, (d) => { d.is = 1; d.ia = null; d.bh = null; d.hp = null; }],
  ["behavior-ok", { behavior: true }, (d) => { d.bh = { n: [0, 0, 0, 0, 0, 0, 0], a: null }; }],
  ["detect-ia-null", { detectAutomatedInteractions: true }, () => {}], ["detect-ia-clicks", { detectAutomatedInteractions: true }, (d) => { d.ia = [3, 3]; }],
  ["detect-ia-lw", { detectAutomatedInteractions: true }, (d) => { d.lw = 1; d.ia = null; d.bh = null; }],
  ["block-ia-clicks", { blockAutomatedInteractions: true, detectAutomatedInteractions: true }, (d) => { d.ia = [3, 0]; }],
  ["block-ia-keys", { blockAutomatedInteractions: true, detectAutomatedInteractions: true }, (d) => { d.ia = [0, 4]; }],
  ["block-ia-only", { blockAutomatedInteractions: true }, (d) => { d.ia = [5, 5]; }],
  ["block-ia-reduced", { blockAutomatedInteractions: true }, (d) => { d.lw = 1; d.ia = null; d.bh = null; }],
  ["all-flags", { noWasm: true, detectAutomatedInteractions: true }, (d) => { d.wa = 0; d.ia = [3, 3]; d.ce = 1; d.hp = null; d.ag = ["automation", "cdp_trap"]; }],
]) mk(`built-${name}`, (d) => { fn(d); }, patch);

// stale / clock
mk("built-stale-future", (d) => { d.el = 100000; });
mk("built-stale-now", null, {}, { now: meta0.iat + el0 - 5001 });
mk("built-fresh-edge", null, {}, { now: meta0.iat + el0 - 5000 });
mk("built-ttl-edge", (d) => { d.el = 605000; }, {}, { now: meta0.iat + 700000 });
mk("built-ttl-over", (d) => { d.el = 605001; }, {}, { now: meta0.iat + 700000 });
mk("built-no-iat", (d) => { d.el = 10 ** 9; }, { iat: undefined });
mk("built-no-expires", (d) => { d.el = 10 ** 9; }, { expires: undefined }, { now: meta0.iat + 10 ** 10 });

// non-canonical serialisations with a correct state for the actual text d
const text0 = (d) => instr.serializeBound(d);
for (const [name, fn] of [
  ["spaces", (d) => text0(d).replace(":", ": ")], ["trailing-nl", (d) => text0(d) + "\n"], ["leading-space", (d) => " " + text0(d)],
  ["unsorted", (d) => JSON.stringify({ v: d.v, el: d.el, ag: d.ag, p: d.p, vp: d.vp, hp: d.hp, ia: d.ia, bh: d.bh, ce: d.ce })],
  ["upper-hex", (d) => text0(d).replace(/\\u([0-9a-f]{4})/, (_, h) => "\\u" + h.toUpperCase())],
  ["float-int", (d) => text0(d).replace('"el":1500', '"el":1500.0')], ["exp-int", (d) => text0(d).replace('"el":1500', '"el":1.5e3')],
  ["dup-key", (d) => text0(d).replace('"ag":', '"el":1500,"ag":')], ["escaped-slash", (d) => text0(d).replace("Mozilla", "Mozilla\\/")],
  ["escaped-char", (d) => text0(d).replace('"ag"', '"\\u0061g"')], ["array-root", () => "[]"], ["null-root", () => "null"], ["empty", () => ""], ["garbage", () => "{"],
]) mk(`built-text-${name}`, null, {}, { serialized: (d) => fn(d) });

// seeded random probe edits (valid structure) to exercise detect through verify
const probePool = [null, true, false, 0, 1, 3, 33, "x", [], {}, [0, 0], ["a"], { s: 0 }];
const pkeys = Object.keys(data0.p);
for (let i = 0; i < 20; i++) {
  mk(`built-random-${i}`, (d) => {
    for (let j = 0, n = r.int(1, 3); j < n; j++) d.p[r.pick(pkeys)] = r.pick(probePool);
    if (r.chance(0.3)) d.ag = r.pick([["automation"], ["cdp_trap"], ["shadow_patched"], []]);
    if (r.chance(0.2)) d.hp = null;
  }, r.chance(0.5) ? { blockAutomatedBrowsers: true } : {});
}
// recorded Firefox as base for block mode
add("recorded-firefox-block-built", { ...ff.meta, blockAutomatedBrowsers: true }, build({ ...ff.meta, blockAutomatedBrowsers: true }, (() => { const d = JSON.parse(ff.payload.d); d.el = 1000; return d; })()), ff.meta.iat + 1100);

writeFileSync(outFile, JSON.stringify({ recorded: recs, vectors }));
const reasons = {};
for (const v of vectors) reasons[v.reason ?? "valid"] = (reasons[v.reason ?? "valid"] ?? 0) + 1;
console.log("vectors", vectors.length, reasons);
