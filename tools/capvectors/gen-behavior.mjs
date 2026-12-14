// Cross-implementation vectors for internal/capcore/behavior.go and the trace
// part of agents.go: validateTrace, analyzeBehavior, traceDigest and
// agentFromTrace of the ORIGINAL capjs-core 0.1.25 on
//   - synthetic traces (human-like paths, linear/polynomial runs, warps,
//     touch, key/click activation, typing) with threshold-hugging parameters,
//   - mutation fuzz (odd types, -0, 1e999, boundary numbers, missing keys),
//   - REAL traces recorded in Chromium and Firefox (record-behavior.mjs).
// Also toFixed/hypot vectors for the JS math helpers.
//
//   node gen-behavior.mjs [--real real.json]
//
// Without --real the real traces already in testdata/behavior-vectors.json
// are kept. Output (gzip): internal/capcore/testdata/behavior-vectors.json.gz.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { gzipSync, gunzipSync } from "node:zlib";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { rng } from "./instr-lib.mjs";

const require = createRequire(import.meta.url);
const coreDir = require.resolve("capjs-core").replace(/index\.js$/, "");
const { analyzeBehavior, validateTrace, traceDigest } = await import(pathToFileURL(coreDir + "behavior.js").href);
const { agentFromTrace } = await import(pathToFileURL(coreDir + "agents.js").href);

const OUT = new URL("../../internal/capcore/testdata/behavior-vectors.json.gz", import.meta.url);
const realArg = process.argv.indexOf("--real");
const R = rng(0xbe4a);

const r1 = (x) => Math.round(x * 10) / 10;
const r2 = (x) => Math.round(x * 100) / 100;
const pick = (l) => R.pick(l);
const uni = (a, b) => a + R.next() * (b - a);

// ---- trace builders ----

const baseTrace = (over = {}) => ({
  v: 1, res: 0.1, now: 4000, vis: 200, last: -1, us: -1,
  env: [1280, 720, 1, 1, 0, 85, 0, 0], n: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], m: [], k: [], a: null, ...over,
});
const ptrAct = (over = {}) => ({
  k: 0, tr: 1, hid: 0, pt: 0, t: 2500, u: 2590, x: 640, y: 360, cx: 3.2, cy: -4.1, w: 260, h: 70,
  sox: 120, soy: 80, cw: 1, ch: 1, pr: 0.5, ...over,
});

// Edge-hugging value lists.
const EPS = [-1e-9, -0.001, 0, 0.001, 1e-9];
const near = (edge) => edge + pick(EPS);

function humanMoves(to, n, t0, ptype = 0) {
  const from = [uni(0, 900), uni(250, 650)];
  const c1 = [uni(0, 900), uni(0, 700)], c2 = [uni(0, 900), uni(0, 700)];
  const m = [];
  let t = t0;
  for (let i = 1; i <= n; i++) {
    const s = i / n, e = s * s * (3 - 2 * s), u = 1 - e;
    const x = u * u * u * from[0] + 3 * u * u * e * c1[0] + 3 * u * e * e * c2[0] + e * e * e * to[0];
    const y = u * u * u * from[1] + 3 * u * u * e * c1[1] + 3 * u * e * e * c2[1] + e * e * e * to[1];
    t += uni(6, 22);
    m.push([r1(t), r2(x + uni(-0.5, 0.5)), r2(y + uni(-0.5, 0.5)), R.int(1, 3), ptype]);
  }
  return m;
}

// Equidistant straight run (integer or half-grid coordinates, or free).
function lineMoves(from, step, n, t0, dt, mode) {
  const m = [];
  const ang = pick([0, Math.PI / 4, Math.PI / 2, 0.3, 2.1, Math.PI]);
  for (let i = 0; i < n; i++) {
    let x = from[0] + Math.cos(ang) * step * i, y = from[1] + Math.sin(ang) * step * i;
    if (mode === "int") { x = Math.round(x); y = Math.round(y); }
    else if (mode === "half") { x = Math.round(x * 2) / 2; y = Math.round(y * 2) / 2; }
    else { x = r2(x); y = r2(y); }
    m.push([r1(t0 + dt * i), x, y, 1, 0]);
  }
  return m;
}

// Polynomial run (degree 2 or 3), rounded to `dec` decimals.
function polyMoves(deg, n, t0, dec) {
  const x0 = uni(50, 400), y0 = uni(50, 400);
  const vx = uni(8, 20), vy = uni(-6, 12), ax = uni(-0.3, 0.3), ay = uni(-0.3, 0.3), bx = uni(-0.02, 0.02), by = uni(-0.02, 0.02);
  const f = 10 ** dec;
  const m = [];
  for (let i = 0; i < n; i++) {
    const x = x0 + vx * i + ax * i * i + (deg === 3 ? bx * i * i * i : 0);
    const y = y0 + vy * i + ay * i * i + (deg === 3 ? by * i * i * i : 0);
    m.push([r1(t0 + 9 * i), Math.round(x * f) / f, Math.round(y * f) / f, 1, 0]);
  }
  return m;
}

// A click with a controlled trail: `near` points within 30px of the press,
// then a jump of `jump` px from the last far point, etc.
function clickTrace() {
  const at = pick([2500, 1800.5, 3200, 2000, 1500.4, 800]);
  const x = pick([640, 640.5, 512.3, 100, 300.25]), y = pick([360, 360.5, 300.7, 80, 200.5]);
  const nNear = pick([0, 0, 1, 2, 3, 5, 8]);
  const nFar = pick([0, 1, 2, 3, 6, 10, 25]);
  const jump = pick([149.99, 150, 150.01, 90, 200, 400, 29, 31]);
  const farFirstC = pick([1, 1, 2, 3, 0]);
  const m = [];
  let t = at - uni(30, 1400);
  const ang = pick([0, Math.PI / 3, 2, -1]);
  // far trail ending `jump` away from the near cluster
  const cx = x + Math.cos(ang) * (pick([30, near(30), 40, 100]) + jump), cy = y + Math.sin(ang) * (jump + pick([30, 40]));
  for (let i = 0; i < nFar; i++) {
    t += uni(5, 30);
    m.push([r1(t), r2(cx + uni(-40, 40) * (i + 1) / nFar * 0), r2(cy + i * 3), pick([1, 2]), 0]);
  }
  for (let i = 0; i < nNear; i++) {
    t += uni(2, 25);
    const d = pick([0, 0.4, 1, 5, 29.9, 30, 30.0001]);
    m.push([r1(t), r2(x + Math.cos(i) * d), r2(y + Math.sin(i) * d), i === 0 ? farFirstC : 1, 0]);
  }
  if (nNear && m.length && R.chance(0.5)) m[m.length - 1][1] = x, m[m.length - 1][2] = y;
  const lastT = m.length ? m[m.length - 1][0] : 0;
  const gap = pick([3, 5.9, 6, 20, 40, 80, 120, 900, 901, 2]);
  const t0 = r1(Math.max(lastT + gap, at));
  const dwell = pick([3, 3.9, 4, 7.9, 8, 15, 30, 31, 65, 90, 130, 131, 9, 5, 0, -1]);
  const act = ptrAct({
    t: t0, u: dwell < 0 ? -1 : r1(t0 + dwell), x, y,
    cx: pick([0, 0.005, 0.0099, 0.01, 0.5, 0.7499, 0.75, 1, 1.01, 3.2, -0.4]), cy: pick([0, 0.005, 0.0099, 0.01, 0.5, 0.7499, 0.75, 1, -1, -2.2]),
    w: pick([260, 16, 15.9, 100]), h: pick([70, 16, 15.9]),
    sox: pick([0, 0, 120]), soy: pick([0, 0, 80]), pt: 0, tr: pick([1, 1, 1, 0]), hid: pick([0, 0, 0, 1]),
    cw: pick([0, 1, 2, 2.1]), ch: pick([0, 1, 2]), pr: pick([0, 0.5, 1, 0.51, 0.25]),
  });
  return baseTrace({
    res: pick([0.1, 0.1, 1, 2, 2.0001, 100]), vis: pick([200, 200, -1, t0 - 120, t0 - 119.9, t0 - 121, t0 - 5000]),
    last: pick([-1, lastT, lastT - 3000, t0 - 3000, t0 - 2999]), us: pick([-1, -1, t0 - 100, t0 - 2000, t0 - 1999.9, t0 + 10]),
    env: [1280, 720, 1, 1, pick([0, 0, 1]), pick([85, 39.99, 40, 0]), pick([0, 5]), pick([0, 5])],
    n: [0, 0, 0, 0, R.int(0, 5), 0, 1, pick([0, 0, 1]), 0, 0, 0],
    m, a: act, now: t0 + 500,
  });
}

function touchTrace() {
  const t0 = pick([2500, 1500]);
  return baseTrace({
    vis: 200, last: pick([-1, 2000, 100]), now: 4000,
    m: R.chance(0.5) ? humanMoves([640, 360], R.int(1, 10), t0 - 900, 2) : [],
    a: ptrAct({ pt: 2, t: t0, u: pick([t0 + 60, t0 + 7, -1]), cw: pick([0, 1, 2, 2.1, 20]), ch: pick([0, 2, 30]), pr: pick([0, 0.5, 1, 0.9]), sox: pick([0, 40]), soy: pick([0, 40]) }),
  });
}

function pathTrace() {
  const kind = pick(["human", "line_int", "line_half", "line_free", "poly2", "poly3", "poly2_1dec", "poly2_int", "short", "stop_go"]);
  const target = [uni(420, 640), uni(130, 180)];
  let m;
  const t0 = 1000;
  const n = pick([5, 6, 7, 8, 9, 12, 20, 40]);
  switch (kind) {
    case "human": m = humanMoves(target, n, t0); break;
    case "line_int": m = lineMoves([100, 100], pick([8, 10, 12, 7.5]), n, t0, pick([8, 16.6, 20]), "int"); break;
    case "line_half": m = lineMoves([100.5, 100], pick([8, 10, 12]), n, t0, 16, "half"); break;
    case "line_free": m = lineMoves([100.25, 100.5], pick([8, 10, 12, 0.4, 0.5, 0.6, 9]), n, t0, 16, "free"); break;
    case "poly2": m = polyMoves(2, n, t0, 2); break;
    case "poly3": m = polyMoves(3, n, t0, 3); break;
    case "poly2_1dec": m = polyMoves(2, n, t0, 1); break;
    case "poly2_int": m = polyMoves(2, n, t0, 0); break;
    case "short": m = lineMoves([300, 300], pick([5, 6, 7, 7.4]), n, t0, 10, "int"); break;
    default: m = [...lineMoves([100, 100], 10, 4, t0, 10, "int"), ...lineMoves([140, 100], 0.2, 3, t0 + 50, 10, "free"), ...lineMoves([200, 120], 10, 5, t0 + 90, 10, "int")];
  }
  const last = m[m.length - 1];
  const at = pick([last[0] + 30, last[0] + 1500, last[0] + 1500.5, last[0] + 60, last[0] + 3000]);
  const press = pick([last[1], target[0]]), py = pick([last[2], target[1]]);
  return baseTrace({ m, now: at + 500, a: ptrAct({ t: at, u: at + pick([85, 10, 120]), x: press, y: py, cx: pick([press - 530, 0.4, 5]), cy: pick([py - 155, 0.3, -9]) }) });
}

function keyActTrace() {
  const t0 = pick([2000, 2500]);
  const dw = pick([5, 7.9, 8, 60, -1]);
  return baseTrace({
    n: [0, 0, 0, 0, 0, pick([1, 3]), 0, 0, 0, 0, 0],
    k: R.chance(0.3) ? [[t0, dw]] : [],
    a: { k: pick([1, 2]), tr: pick([1, 1, 0]), hid: pick([0, 0, 1]), t: t0, u: dw < 0 ? -1 : r1(t0 + dw), cx: pick([undefined, 1.4, "5", [3], {}, null, true, "  7 ", [], "0x10", "abc", [[2]], 1e300]), cy: pick([undefined, -2.6, "2.5", [1, 2], null, false, 7.5, "1e3"]) },
    res: pick([0.1, 2, 2.5]), vis: pick([200, -1]), last: pick([-1, 1000]), now: 3500,
  });
}

// Key timing; intervals around a chosen median with controlled spread.
function typingTrace(withAct) {
  const n = pick([6, 7, 8, 9, 12, 20, 40, 64]);
  const med = pick([20, 24.9, 25, 25.1, 42, 41.9, 62, 62.1, 50, 55, 80, 120, 200, 400, 1999, 2000]);
  const jitter = pick([0, 0, 0.5, 1, 4, 8, 10, 0.08 * med, 0.081 * med, 40]);
  const dwellBase = pick([20, 25, 32, 33, 19.9, 90, 100, 0, -1]);
  const dwJit = pick([0, 1, 3, 6, 7, 15, 0.12 * dwellBase, 40]);
  const k = [];
  let t = 500;
  for (let i = 0; i < n; i++) {
    t = r1(t + med + (jitter ? uni(-jitter, jitter) : 0));
    k.push([t, dwellBase < 0 && i % 3 ? -1 : r1(Math.max(0, dwellBase + (dwJit ? uni(-dwJit, dwJit) : 0)))]);
  }
  if (R.chance(0.2)) k[R.int(0, n - 1)][0] = k[0][0]; // equal / out-of-order downs
  const cnt = [0, 0, 0, 0, 0, n, 0, 0, pick([0, 0, 1]), pick([0, 0, 2]), pick([0, 0, 1, 2, 3, -1])];
  if (cnt[10] < 0) cnt.pop();
  return baseTrace({
    res: pick([0.1, 0.1, 2, 2.01, 100]), k, now: t + 800,
    n: cnt,
    a: withAct ? ptrAct({ t: t + 100, u: t + 160 }) : null,
  });
}


// Clicks shaped like the agentFromTrace rules (warp at the press point with
// gap/dwell/centre/integer-coordinate values hugging every limit).
function agentClickTrace() {
  const branch = pick(["cdp", "bu", "cic", "gem", "gem2", "ax", "center", "rand"]);
  const at = pick([2500, 2500.4, 3100]);
  const integer = branch === "cic" || branch === "gem" || branch === "gem2" || R.chance(0.3);
  const x = integer ? pick([640, 512, 100]) : pick([640.5, 512.3]), y = integer ? pick([360, 200]) : pick([360.5, 200.7]);
  const gap = { cdp: pick([0.5, 2, 5.9, 6]), bu: pick([34.9, 35, 60, 90, 90.1]), cic: pick([79.9, 80, 300, 900, 900.1]), gem: pick([3.9, 4, 10, 15, 15.1]), gem2: pick([4, 9, 15]), ax: 2000, center: pick([50, 20]), rand: pick([1, 10, 100, 1000]) }[branch];
  const dwell = { cdp: pick([0, 1, 3.9, 4]), bu: pick([64.9, 65, 100, 130, 130.1]), cic: pick([8.9, 9, 20, 30, 30.1]), gem: pick([3.9, 4, 10, 15, 15.1]), gem2: pick([4, 9, 15]), ax: pick([0, 0.9, 1]), center: pick([20, 90]), rand: pick([2, 12, 80]) }[branch];
  const exact = branch === "bu" || branch === "center" || branch === "cdp" || branch === "ax";
  const cx = exact ? pick([0, 0.009, 0.0099, 0.01, -0.005]) : branch.startsWith("gem") ? pick([-1, 0, 1, 1.0001, 0.6]) : pick([0.4, 3.2, 7]);
  const cy = exact ? pick([0, 0.009, 0.01]) : branch.startsWith("gem") ? pick([-1, 0.7, 1, 1.1]) : pick([0.4, -2.1, 7]);
  const m = [];
  const extra = branch === "ax" ? 0 : pick([0, 0, 1, 2, 3]);
  for (let i = 0; i < extra; i++) m.push([r1(at - gap - 200 - 150 * i), r2(x + 300 + i * 50), r2(y + 120), 1, 0]);
  if (branch !== "ax") m.push([r1(at - gap), pick([x, x, x + 0.5, x + 0.99, x + 1]), y, pick([1, 2]), 0]);
  m.sort((a, b) => a[0] - b[0]);
  return baseTrace({
    res: pick([0.1, 0.1, 2, 2.01]), m, now: at + 500, vis: 200,
    a: ptrAct({ t: at, u: r1(at + dwell), x, y, cx, cy, pr: branch === "ax" ? 0 : pick([0, 0.5]), w: pick([260, 16, 15.9]), h: pick([70, 16]), tr: 1, hid: 0 }),
  });
}

const BUILDERS = [
  [3, clickTrace], [3, pathTrace], [1, touchTrace], [1, keyActTrace], [3, () => typingTrace(false)], [1, () => typingTrace(true)],
  [1, () => baseTrace()], [1, () => baseTrace({ n: [3, 1, 2, 0, 9, 0, 4, 2, 0, 0, 0], res: 100 })],
];
const WEIGHTED = BUILDERS.flatMap(([w, f]) => Array(w).fill(f));

// ---- serialization with raw tokens (-0, 1e999 ...) ----

const RAW = (s) => `__RAW:${s}__`;
function serialize(v) {
  return JSON.stringify(v, (_k, x) => (x === undefined ? undefined : x)).replace(/"__RAW:([^"]*)__"/g, "$1");
}

const BOUNDARY_NUMS = [
  0, 1, -1, 0.5, RAW("-0"), RAW("1e999"), RAW("-1e999"), RAW("1e-7"), 1e7, 1e7 + 1, 1e5, -1e5, 100001, 100000.001, -100001, 10000, 10001, -10000, -10001,
  21600000, 21600001, -10000.5, 1000, 1000.5, 1001, 60000, 60001, -2, 0.1 + 0.2, 2 ** 53, 1e21, 1.5, 3, 5, 8, 10, 11, 2, 255,
];
const ODD_VALUES = [null, true, false, "1", "x", "", [], {}, [1], [[1, 2]], { a: 1 }, 0, RAW("-0")];

function walk(o, path, out) {
  out.push([...path]);
  if (Array.isArray(o)) o.forEach((c, i) => walk(c, [...path, i], out));
  else if (o && typeof o === "object") for (const k of Object.keys(o)) walk(o[k], [...path, k], out);
  return out;
}
function mutate(base) {
  const t = JSON.parse(JSON.stringify(base));
  const count = pick([1, 1, 1, 2, 3]);
  for (let c = 0; c < count; c++) {
    const paths = walk(t, [], []).filter((p) => p.length);
    if (!paths.length) break;
    const p = pick(paths);
    const parent = p.slice(0, -1).reduce((o, k) => o[k], t);
    const key = p[p.length - 1];
    const leaf = parent[key];
    const op = R.next();
    if (op < 0.45 && (typeof leaf === "number" || leaf === null)) parent[key] = pick(BOUNDARY_NUMS);
    else if (op < 0.6) parent[key] = structuredClone(pick(ODD_VALUES));
    else if (op < 0.7) { if (Array.isArray(parent)) parent.splice(key, 1); else delete parent[key]; }
    else if (op < 0.8 && Array.isArray(leaf)) leaf.push(leaf.length ? leaf[leaf.length - 1] : 0);
    else if (op < 0.85 && Array.isArray(leaf)) leaf.pop();
    else if (op < 0.92 && typeof leaf === "number") parent[key] = leaf + pick([1e-9, -1e-9, 0.001, -0.001, 1, -1, 1000]);
    else if (op < 0.96 && Array.isArray(parent) && parent.length > 1) { const j = R.int(0, parent.length - 1); [parent[key], parent[j]] = [parent[j], parent[key]]; }
    else if (typeof leaf === "number") parent[key] = Math.abs(leaf) * pick([2, 0.5, 1e3]);
    else parent[key] = structuredClone(pick(ODD_VALUES));
  }
  return t;
}

// ---- evaluation ----

const jsNum = (x) => (x === null ? null : String(x));
function evaluate(raw, ctxIn) {
  const parsed = JSON.parse(raw);
  const ctx = { strict: ctxIn.strict, replayed: ctxIn.replayed, ...(ctxIn.threshold !== null && { threshold: ctxIn.threshold }) };
  const invalid = validateTrace(parsed);
  const res = analyzeBehavior(parsed, ctx);
  return {
    invalid: invalid ?? null,
    score: jsNum(res.score),
    verdict: res.verdict,
    flags: res.flags,
    signals: JSON.stringify(res.signals),
    digest: res.digest,
    digestAll: invalid ? null : traceDigest(parsed),
    agent: invalid ? null : agentFromTrace(parsed).map((f) => ({ agent: f.agent, confidence: f.confidence, evidence: f.evidence })),
  };
}

const THRESHOLDS = [null, null, null, 0.75, 0.4, 0.6, 0.9, 0.5, 0.35, 0.895, 0.1, 1];
function randomCtx() {
  return { strict: R.chance(0.2), replayed: R.chance(0.1), threshold: pick(THRESHOLDS) };
}

const cases = [];
let name = 0;
function add(kind, rawOrObj, ctx = { strict: false, replayed: false, threshold: null }, extra = {}) {
  const raw = typeof rawOrObj === "string" ? rawOrObj : serialize(rawOrObj);
  const c = { name: `${kind}-${name++}`, kind, ctx, raw, ...extra, expect: evaluate(raw, ctx) };
  // Plain JSON when it round-trips exactly, else keep the raw text.
  try {
    if (JSON.stringify(JSON.parse(raw)) === raw) { c.trace = JSON.parse(raw); delete c.raw; }
  } catch {}
  cases.push(c);
  return c;
}

// Undefined / null.
cases.push({ name: "undefined", kind: "special", ctx: { strict: false, replayed: false, threshold: null }, undef: true, expect: (() => {
  const res = analyzeBehavior(undefined, {});
  return { invalid: validateTrace(undefined), score: jsNum(res.score), verdict: res.verdict, flags: res.flags, signals: JSON.stringify(res.signals), digest: res.digest, digestAll: null, agent: null };
})() });
add("special-null", "null");
for (const raw of ["0", "\"x\"", "[]", "{}", "true", "[1,2]", "1e999"]) add("special-type", raw);

// Synthetic families.
const mainTraces = [];
for (let i = 0; i < 1100; i++) {
  const t = pick(WEIGHTED)();
  mainTraces.push(t);
  add("synthetic", t, i % 3 === 0 ? randomCtx() : { strict: false, replayed: false, threshold: null });
}

for (let i = 0; i < 700; i++) {
  const t = agentClickTrace();
  mainTraces.push(t);
  add("agentclick", t, i % 4 === 0 ? randomCtx() : { strict: false, replayed: false, threshold: null });
}

// Real traces.
let real = [];
if (realArg >= 0 && realArg > 0) real = JSON.parse(readFileSync(process.argv[realArg + 1], "utf8"));
else if (existsSync(OUT)) {
  real = JSON.parse(gunzipSync(readFileSync(OUT)).toString("utf8")).cases.filter((c) => c.kind === "real").map((c) => ({ engine: c.engine, version: c.version, mode: c.mode, scenario: c.scenario, trace: c.trace }));
}
real = real.filter((x) => x.trace);
const realTraces = [];
for (const rec of real) {
  add("real", rec.trace, { strict: false, replayed: false, threshold: null }, { engine: rec.engine, version: rec.version, mode: rec.mode, scenario: rec.scenario });
  realTraces.push(rec.trace);
}
for (const rec of real) {
  add("real-ctx", rec.trace, { strict: true, replayed: R.chance(0.5), threshold: pick(THRESHOLDS) });
}

// Mutation fuzz over synthetic and real traces.
const pool = [...mainTraces.slice(0, 300), ...realTraces, ...realTraces];
for (let i = 0; i < 1300; i++) add("mutant", mutate(pick(pool)), randomCtx());

// Score-edge thresholds: threshold == score and neighbours.
for (const c of cases.filter((x) => x.kind === "synthetic" && x.expect.score !== null && x.expect.score !== "0").slice(0, 150)) {
  const s = Number(c.expect.score);
  const raw = c.raw ?? JSON.stringify(c.trace);
  for (const th of [s, s + 0.001, s - 0.001]) add("thresh", raw, { strict: false, replayed: false, threshold: Math.round(th * 1000) / 1000 });
}

// ---- JS math helper vectors ----

const fixedCases = [];
const FIXED_X = [12.25, 0.0625, 0.5, 1.5, 2.5, 0.05, 0.15, 0.25, 0.35, 1.005, 1.45, 8.345, 10.235, 2.675, 0.045, 0.0005, 0.00049999, 0.0015, 1.0005, 5e-7, 1e21, 1e22, 123456789012345680000, 0.1 + 0.2, 1 / 3, 2 / 3, 0.995, 0.9995, 0.99995, 99.995, 7.5, 0.1245, 3.14159, 1e-10, 4.35, 4.45, 0.049999999999999996, 0.07500000000000001, 0.6, 0.8950000000000001];
for (const x of FIXED_X) for (const d of [0, 1, 2, 3, 4]) for (const s of [1, -1]) fixedCases.push([s * x, d, (s * x).toFixed(d)]);
for (let i = 0; i < 3000; i++) {
  const x = pick([uni(-300, 300), Math.round(uni(-3000, 3000)) / 8, Math.round(uni(-30000, 30000)) / 16, Math.round(uni(-3e5, 3e5)) / 1000 + 5e-4, uni(0, 1), uni(-1e5, 1e5)]);
  const d = pick([0, 1, 2, 3, 4]);
  fixedCases.push([x, d, x.toFixed(d)]);
}
const hypotCases = [];
for (let i = 0; i < 4000; i++) {
  const k = i % 4;
  let a, b;
  if (k === 0) { const t = pick([[3, 4], [5, 12], [8, 15], [7, 24], [20, 21], [9, 40], [6, 8], [18, 24], [36, 48], [90, 120], [30, 40]]); const s = pick([1, 2, 3, 10, 0.5, 0.1, 7]); a = t[0] * s; b = t[1] * s; }
  else if (k === 1) { a = R.int(-200, 200); b = R.int(-200, 200); }
  else if (k === 2) { a = r2(uni(-200, 200)); b = r1(uni(-200, 200)); }
  else { a = uni(-1e5, 1e5); b = uni(-1e5, 1e5); }
  hypotCases.push([a, b, Math.hypot(a, b)]);
}

const counts = {};
const malformedByKind = {};
for (const c of cases) if (c.expect.invalid) malformedByKind[c.kind] = (malformedByKind[c.kind] ?? 0) + 1;
console.log('malformed by kind', malformedByKind);
for (const c of cases) counts[c.kind] = (counts[c.kind] ?? 0) + 1;
const verdicts = {}, flagSeen = {}, evSeen = {};
for (const c of cases) {
  verdicts[c.expect.verdict] = (verdicts[c.expect.verdict] ?? 0) + 1;
  for (const f of c.expect.flags) flagSeen[f] = (flagSeen[f] ?? 0) + 1;
  for (const a of c.expect.agent ?? []) evSeen[a.evidence] = (evSeen[a.evidence] ?? 0) + 1;
}
console.log("cases", cases.length, counts);
console.log("verdicts", verdicts);
console.log("flags", flagSeen);
console.log("agent evidence", evSeen);

writeFileSync(OUT, gzipSync(JSON.stringify({
  source: "capjs-core 0.1.25 behavior.js/agents.js; real traces from record-behavior.mjs (Playwright Chromium/Firefox, synthetic input)",
  cases, toFixed: fixedCases, hypot: hypotCases,
}) + "\n", { level: 9 }));
console.log("wrote", OUT.pathname);
