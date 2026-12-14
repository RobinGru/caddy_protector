// Writes internal/capcore/testdata/detect-vectors.json: detectAutomation vectors from the ORIGINAL
// capjs-core 0.1.25. Bases are probe vectors recorded from real browsers (record-instr.mjs); the
// mutations are stored as path edits that the Go test replays on the same base, the expected
// result of the mutation is stored as a diff against the base result.
// Run: node gen-detect.mjs [--record rec.json]   (without --record the stored bases are reused)
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { instr, detect, rng, canonicalClone } from "./instr-lib.mjs";

const outFile = fileURLToPath(new URL("../../internal/capcore/testdata/detect-vectors.json", import.meta.url));
const FONT_STACKS = 17;
const ri = process.argv.indexOf("--record");

// Probe vector as instrumentation.js builds it from the bound data.
const toVector = (data) =>
  canonicalClone({
    ...data.p,
    ...(data.vp && { innerWH: data.vp }),
    cdp: { trap: data.ag.includes("cdp_trap") || data.hp?.cdp === true, shadow: !data.ag.includes("shadow_patched") },
    ...(data.hp && { host: data.hp }),
    ...(data.bh && { bhn: data.bh.n, bha: data.bh.a }),
  });

let bases;
if (ri > 0) {
  const rec = JSON.parse(readFileSync(process.argv[ri + 1], "utf8"));
  bases = rec
    .filter((e) => !e.block && e.out.result)
    .map((e) => ({ name: e.browser, vector: toVector(JSON.parse(e.out.result.d)) }));
} else {
  bases = JSON.parse(readFileSync(outFile, "utf8")).bases.filter((b) => b.name !== "chrome-windows");
}

const DEL = { $del: true };
const clone = (v) => JSON.parse(JSON.stringify(v));
function apply(vector, sets) {
  const v = clone(vector);
  for (const [path, val] of sets) {
    let o = v;
    for (let i = 0; i < path.length - 1; i++) {
      if (o[path[i]] === null || typeof o[path[i]] !== "object") o[path[i]] = {};
      o = o[path[i]];
    }
    const k = path[path.length - 1];
    if (val && val.$del) delete o[k];
    else o[k] = clone(val);
  }
  return canonicalClone(v);
}
const run = (vector) => detect.detectAutomation(vector, { fontStackCount: FONT_STACKS });
const row = (c) => [c.id, c.passed, c.detail, c.gating];

const winUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
const macUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
const ffUA = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
const droidFF = "Mozilla/5.0 (Android 14; Mobile; rv:140.0) Gecko/140.0 Firefox/140.0";
const brandsGC = [{ brand: "Google Chrome", version: "140" }].map(() => "Google Chrome/140");
const chromeLike = [
  ["uaDataPresent", true], ["uaData", { brands: ["Chromium", "Google Chrome"], mobile: false, platform: "Windows" }],
  ["webdriver", false], ["ua", winUA], ["engine", { hasChrome: true, hasMozInnerScreenX: false }],
  ["isExtended", true], ["mainNav", { brands: "Chromium/140,Google Chrome/140", brave: false, cn: 1, ddg: false, gl: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060, D3D11)", hc: 8, languages: "en-US,en", platform: "Win32", tz: "Europe/Berlin", ua: winUA }],
  ["workerNav", { brands: "Chromium/140,Google Chrome/140", brave: false, cn: 1, ddg: false, gl: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060, D3D11)", hc: 8, languages: "en-US,en", platform: "Win32", tz: "Europe/Berlin", ua: winUA }],
  ["fontWidths", [100.5, 220.25, 80.75, 120.5, 99.1, 140.3, 101.2, 210.4, 90.9, 130.7, 111.1, 99.9, 150.5, 77.7, 88.8, 120.1, 133.3]], ["fm", 100.5],
  ["voices", [10, 3]], ["mc", [1, 1]], ["eme", 1], ["tzo", 0], ["lc", [2147483647, false]], ["ws", 3], ["nl", 1],
  [["screen"], { dpr: 1.25, height: 1080, width: 1920 }], ["outerWH", [1920, 1040]], ["innerWH", [1900, 960]], ["maxTouchPoints", 0],
  ["na", 255], ["hev", { ar: "x86" }], ["tamper", { fnToString: true }],
  [["sg", "automationMarkers"], { s: 0, v: [] }], [["sg", "nodeProcess"], { s: 0, v: false }], [["sg", "frameWebdriver"], { s: 0, v: false }],
  [["sg", "mathRandom"], { s: 0, v: [0.12, 0.7, 0.33] }], [["sg", "userAgent"], { s: 0, v: winUA }],
  [["host", "nav"], { brands: "Chromium/140,Google Chrome/140", ddg: false, hc: 8, languages: "en-US,en", platform: "Win32", ua: winUA, webdriver: false }],
  [["host", "cdp"], false], [["cdp"], { trap: false, shadow: true }], [["activeText"], ["rgb(0, 0, 0)", true]], [["ws"], 4], [["cv"], [1, 10]],
  [["glsh"], { r: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060, D3D11)", t: "hlsl" }], [["gpu"], { v: "nvidia", n: 0 }],
].map(([k, v]) => [Array.isArray(k) ? k : [k], v]);

// Targeted edits: each fires (or almost fires) one check.
const targeted = [
  [["webdriver"], true], [["webdriver"], DEL], [["webdriver"], "yes"], [["webdriver"], null],
  [["ua"], "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/140.0.0.0 Safari/537.36"],
  [["ua"], winUA], [["ua"], macUA], [["ua"], ffUA], [["ua"], "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1"],
  [["ua"], 5], [["ua"], DEL],
  [["uaDataPresent"], true], [["uaData"], { brands: [], mobile: false }], [["uaData"], { brands: ["HeadlessChrome"] }], [["uaData"], { mobile: true }],
  [["engine"], { hasChrome: false, hasMozInnerScreenX: false }], [["engine"], { hasChrome: true }], [["engine"], { hasMozInnerScreenX: true }],
  [["oscpu"], "Linux x86_64"], [["productSub"], "20100101"], [["deviceMemory"], 8],
  [["fontWidths"], [100, 200, 300, 400, 500, 600, 100, 200, 300, 400, 500, 600, 100, 200, 300, 400, 500]],
  [["fontWidths"], [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]], [["fontWidths"], [1, 2, 3]], [["fontWidths"], DEL],
  [["fontWidths"], [1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 1.5, 2.5, 3.5, 4.5, 5.5]],
  [["screen", "dpr"], 1], [["screen", "dpr"], 2], [["screen", "dpr"], 1.5], [["screen", "dpr"], "x"],
  [["screen"], { dpr: 1, height: 800, width: 1280 }], [["screen"], DEL], [["screen"], []],
  [["outerWH"], [1280, 2000]], [["outerWH"], [1280, 820]], [["outerWH"], "x"], [["isExtended"], false], [["isExtended"], true],
  [["innerWH"], [1280, 720]], [["innerWH"], [1920, 1080]], [["innerWH"], DEL],
  [["mainNav", "brave"], true], [["mainNav", "ddg"], true], [["mainNav"], DEL], [["mainNav", "languages"], "de-DE,de"],
  [["workerNav", "ua"], "Other/1.0"], [["workerNav", "platform"], "Win32"], [["workerNav", "hc"], 2], [["workerNav", "languages"], "xx"],
  [["workerNav", "tz"], "Asia/Tokyo"], [["workerNav", "gl"], "other"], [["workerNav"], DEL], [["workerNav", "brands"], "A/1"], [["workerNav", "hc"], null],
  [["stealth"], { iframe: true, runtime: false }], [["stealth"], { iframe: true, runtime: true }], [["stealth"], DEL],
  [["juggler"], true], [["tamper"], { fnToString: false, toDataURL: false }], [["tamper"], { "10": false, a: false, "2": false }],
  [["tamper"], DEL], [["lies"], ["a", "b", "fnToString", 3]], [["lies"], ["x".repeat(50)]],
  [["evalLen"], 33], [["evalLen"], 37], [["evalLen"], 40], [["evalLen"], "33"],
  [["activeText"], ["rgb(255, 0, 0)", false]], [["tzo"], 60], [["tzo"], -120], [["tzo"], 7], [["tzo"], 1695], [["tzo"], 0],
  [["lc"], [2147483647, false]], [["lc"], [1215752191, true]], [["ws"], 3], [["ws"], 4], [["nl"], 0], [["nl"], 1], [["urlq"], "file:///C:/"],
  [["langs"], [0, true]], [["langs"], [2, false]], [["langs"], DEL],
  [["host", "nav", "platform"], "Win32"], [["host", "nav", "languages"], "xx"], [["host", "nav", "webdriver"], true],
  [["host", "nav", "brands"], "Q/1"], [["host", "nav", "hc"], 3], [["host", "nav"], DEL], [["host", "doc"], true], [["host", "dm"], true],
  [["host", "ha"], ["data-playwright", "lang", "ng-version", "scraper"]], [["host", "app"], "tauri"], [["host", "app"], "electron"],
  [["host", "ec"], [0, 0, 0]], [["host"], DEL],
  [["cdp"], { trap: true, shadow: true }], [["cdp"], { trap: false, shadow: false }],
  [["mainNav", "gl"], "Google SwiftShader"], [["mainNav", "gl"], "llvmpipe (LLVM 15)"], [["mainNav", "gl"], "Apple GPU"], [["mainNav", "gl"], "Intel(R) UHD Graphics"],
  [["gpu"], { f: true }], [["gpu"], { v: "nvidia", n: 0 }], [["gpu"], { v: "AMD Radeon", n: 0 }], [["gpu"], { v: "Apple M2", n: 1 }],
  [["glsh"], { r: "Apple GPU", t: "hlsl" }], [["glsh"], { r: "Metal Renderer", t: "metal" }], [["glsh"], { r: "x", t: "bogus" }],
  [["cv"], [0, 100]], [["cv"], [0, 10]], [["cv"], DEL], [["workerNav", "cn"], 0], [["mainNav", "cn"], 0],
  [["hev"], { ar: "x86" }], [["hev"], { ar: "ARM" }], [["na"], 127], [["na"], 255], [["mainNav", "platform"], "Linux armv8l"],
  [["ig"], ["foo", "bar", 3, "x".repeat(40)]], [["ig"], []], [["ig"], DEL],
  [["sd"], ["isTrusted", "objectToInspect", "foo"]], [["sd"], ["a", "b"]], [["no"], ["webdriver", "x"]], [["no"], []],
  [["voices"], [10, 0]], [["voices"], [0, 0]], [["fm"], 1000], [["fm"], DEL],
  [["mc"], [0, 1]], [["mc"], [0, 0]], [["eme"], 0], [["eme"], 1], [["sm"], 0], [["sm"], 1], [["mct"], true],
  [["kbd"], ["q", "z", "a"]], [["kbd"], ["a", "z"]], [["kbd"], ["q", 1]], [["mainNav", "languages"], "de-AT,de"], [["mainNav", "languages"], "fr-BE"],
  [["mainNav", "languages"], "DE"], [["mainNav", "languages"], " fr-FR , en"],
  [["bhn"], [1, 1, 1, 1, 1, 1, 5, 0]], [["bhn"], [1, 1, 1]], [["bha"], { tr: 1, k: 0 }], [["bha"], { tr: 1, k: 1 }], [["bha"], { tr: 1, k: 2 }],
  [["plugins"], []], [["maxTouchPoints"], "x"], [["maxTouchPoints"], 5], [["tamper"], 5],
  [["sg", "nodeProcess"], { s: 0, v: true }], [["sg", "frameWebdriver"], { s: 0, v: true }], [["sg", "mathRandom"], { s: 0, v: [0.5, 0.5, 0.5] }],
  [["sg", "mathRandom"], { s: 0, v: [1, "1", 1] }], [["sg", "mathRandom"], { s: 0, v: [0, -0] }], [["sg", "mathRandom"], { s: -2 }],
  [["sg", "automationMarkers"], { s: 0, v: ["webdriver", "foo", "selenium"] }], [["sg", "automationMarkers"], { s: 1 }],
  [["sg", "attackGlobals"], { s: 0, v: ["beef", "other", "CoinHive"] }], [["sg", "strippedBrowser"], { s: 0, v: true }],
  [["sg", "languagesWritable"], { s: 0, v: true }], [["sg", "getterToStringTrap"], { s: 0, v: true }], [["sg", "userAgent"], { s: 0, v: "different" }],
  [["sg", "navigatorMethodNames"], { s: 0, v: ["a"] }], [["sg", "pluginPrototypes"], { s: 0, v: false }], [["sg", "mimeTypePrototypes"], { s: 0, v: false }],
  [["sg", "vendorGlobals"], { e: "boom" }], [["sg", "eventIsTrusted"], { e: "x", s: -3 }], [["sg", "nodeProcess"], { e: "x" }],
  [["sg", "frameWebdriver"], { s: 1 }], [["sg", "frameWebdriver"], { s: -1 }], [["sg"], DEL], [["sg"], []], [["sg"], null],
  [["probe"], 1],
];

const pool = [null, true, false, 0, 1, -1, 2, 3, 4, 33, 37, 127, 255, 1e21, "x", "", "Linux", "Windows NT 10.0", "fr-FR", [], {}, [0], [0, 0], [1, true], ["a"], { s: 0 }, { e: 1 }, DEL];
const paths = (v, prefix = [], out = []) => {
  out.push(prefix);
  if (v && typeof v === "object")
    for (const k of Object.keys(v)) paths(v[k], [...prefix, Array.isArray(v) ? Number(k) : k], out);
  return out;
};

const r = rng(0xd373c7);
// derived base: realistic desktop Chrome on Windows (passes every gating check)
const recIdx = bases.findIndex((b) => b.name === "chromium-new-headless");
const ffIdx = bases.findIndex((b) => b.name === "firefox");
const cwIdx = bases.push({ name: "chrome-windows", vector: apply(bases[recIdx].vector, chromeLike) }) - 1;
const muts = [];
const mkMut = (base, sets, name) => muts.push({ name, base, sets });
bases.forEach((_, bi) => mkMut(bi, [], "identity"));
mkMut(cwIdx, [[["voices"], [10, 0]], [["mc"], [0, 0]]], "no-media");
mkMut(cwIdx, [[["ua"], macUA], [["mainNav", "platform"], "MacIntel"], [["lc"], [2147483647, false]]], "mac-claim-libc-win");
for (const bi of [cwIdx, ffIdx, recIdx]) targeted.forEach((s, i) => mkMut(bi, [s], `targeted-${i}`));
for (const bi of bases.keys()) {
  for (let i = 0; i < (bi === cwIdx ? 70 : 12); i++) {
    const sets = [];
    for (let j = 0, n = r.int(1, 3); j < n; j++) {
      const p = r.pick(paths(bases[bi].vector));
      sets.push([p.length ? p : ["x"], r.pick(pool)]);
    }
    mkMut(bi, sets, `random-${i}`);
  }
}

const baseOut = bases.map((b) => ({ name: b.name, vector: b.vector, result: run(b.vector).checks.map(row) }));
const vectors = [];
let ncheck = 0;
for (const m of muts) {
  const v = apply(bases[m.base].vector, m.sets);
  const res = run(v);
  const baseRows = baseOut[m.base].result;
  const diff = [];
  res.checks.forEach((c, i) => {
    const b = baseRows[i];
    if (b[0] !== c.id || b[1] !== c.passed || b[2] !== c.detail || b[3] !== c.gating) diff.push([i, ...row(c)]);
  });
  vectors.push({ name: m.name, base: m.base, sets: m.sets, pass: res.pass, blockedBy: res.blockedBy, riskFlags: res.riskFlags, diff });
  ncheck += res.checks.length;
}
// a few non-object inputs
const direct = [null, 5, "x", [], [1], {}].map((s) => ({ s, res: detect.detectAutomation(s, { fontStackCount: FONT_STACKS }) }));
writeFileSync(outFile, JSON.stringify({ fontStackCount: FONT_STACKS, bases: baseOut.map((b) => ({ name: b.name, vector: b.vector, result: b.result })), vectors, direct }));
console.log("bases", bases.length, "mutations", vectors.length, "pass", vectors.filter((v) => v.pass).length, "distinct riskFlags", new Set(vectors.flatMap((v) => v.riskFlags)).size, "distinct blockedBy", new Set(vectors.flatMap((v) => v.blockedBy)).size);
