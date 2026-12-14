// Generates internal/capcore/instr_templates.go and instr_signals.js.txt from the
// evaluated values of capjs-core 0.1.25 (src/instrumentation.js, src/signals.js).
// Dev tooling only: the Go runtime never executes Node.
//
//   node gen-templates.mjs          write the generated files
//   node gen-templates.mjs --list   print the template index (for writing instr_gen.go)
//
// Constants are evaluated from their JS initialisers. Template literals with
// interpolations are emitted as tp(chunk, key, chunk, key, ..., chunk): the
// chunks are the cooked static text, the keys name the interpolated
// expressions (the exact source text unless normalised below).
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import * as acorn from "acorn";

const require = createRequire(import.meta.url);
const pkgJson = JSON.parse(readFileSync(require.resolve("capjs-core").replace(/src\/index\.js$/, "package.json"), "utf8"));
const coreDir = require.resolve("capjs-core").replace(/index\.js$/, "");
const src = readFileSync(coreDir + "instrumentation.js", "utf8");
const { SIGNALS } = await import(pathToFileURL(coreDir + "signals.js").href);
const outDir = new URL("../../internal/capcore/", import.meta.url);
const list = process.argv.includes("--list");

const ast = acorn.parse(src, { ecmaVersion: "latest", sourceType: "module" });

// Expressions that contain nested templates (or are otherwise not plain
// references) get a fixed name; instr_gen.go computes their values.
const RENAME = {
  'JSON.stringify(`postMessage((${collect})())`)': "workerScriptJSON",
  "i === fold[0] ? `^${g1}` : \"\"": "foldExtra0",
  "i === fold[1] ? `^${g2}` : \"\"": "foldExtra1",
  "cfg.ia ? `${col}?${col}.ia():null` : \"null\"": "iaExpr",
  "cfg.bh ? `${col}?${col}.trace():null` : \"null\"": "bhExpr",
  "randomizeNames(`${COLLECTOR_HEAD}${cfg.bh ? COLLECTOR_TRACE : \"\"}${COLLECTOR_TAIL}`)": "collector",
  "cfg.bh ? COLLECTOR_TRACE : \"\"": "collectorTrace",
  'post(`{type:"cap:ready",nonce:${nonce},observe:${observe}}`)': "postReady",
  'post(`{type:"cap:instr",nonce:${nonce},early:true,result:${emit}(1)}`)': "postEarly",
  'post(`{type:"cap:instr",nonce:${nonce},result:${res}}`)': "postResult",
  'post(`{type:"cap:error",nonce:${nonce},reason:${dvKey}?"script_failed":"env_failed"}`)': "postError",
  'observe ? `${post(`{type:"cap:instr",nonce:${nonce},early:true,result:${emit}(1)}`)};await ${finP};` : ""': "observeEarly",
  'shuffle(envChecks).join("")': "envChecks",
  'checks.join("")': "checks",
  'shuffle(parts).join("")': "parts",
  "buildProbe(pKey, sg)": "probe",
  "JSON.stringify(JSON.stringify(cfg))": "cfgJSONJSON",
  'JSON.stringify(["Bun", "process", "module", "require", "global", "__dirname", "Deno"].map(h))': "leakHashes7",
  'JSON.stringify(["Bun", "process", "require", "global", "__dirname", "Deno"].map(h))': "leakHashes6",
};

function walk(node, parent, fn) {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) return node.forEach((n) => walk(n, parent, fn));
  if (node.type) fn(node, parent);
  for (const k in node) {
    if (k === "type" || k === "start" || k === "end") continue;
    walk(node[k], node.type ? node : parent, fn);
  }
}

function hasTemplate(e) {
  let found = false;
  walk(e, null, (n) => { if (n.type === "TemplateLiteral") found = true; });
  return found;
}

function keyOf(e) {
  const t = src.slice(e.start, e.end);
  if (RENAME[t]) return RENAME[t];
  if (t.startsWith("JSON.stringify(`try { var ${evalLocalVar} = ")) return "evalBodyJSON";
  if (hasTemplate(e)) throw new Error(`expression with nested template needs a RENAME entry: ${t}`);
  let m;
  if ((m = /^h\(("(?:[^"\\]|\\.)*")\)$/.exec(t))) return "h:" + JSON.parse(m[1]);
  if ((m = /^N\("(\$[A-Za-z]+)"\)$/.exec(t))) return "N:" + m[1];
  if ((m = /^JSON\.stringify\((\w+)\)$/.exec(t))) return "json:" + m[1];
  return t;
}

// ---- Go emission helpers ------------------------------------------------
function goString(s) {
  if (/[\ud800-\udfff]/.test(s.replace(/[\ud800-\udbff][\udc00-\udfff]/g, ""))) throw new Error("lone surrogate");
  // eslint-disable-next-line no-control-regex
  if (!/[`\r\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f﻿]/.test(s)) return "`" + s + "`";
  let o = '"';
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (ch === '"') o += '\\"';
    else if (ch === "\\") o += "\\\\";
    else if (ch === "\n") o += "\\n";
    else if (ch === "\r") o += "\\r";
    else if (ch === "\t") o += "\\t";
    else if (c < 0x20 || c === 0x7f || c === 0xfeff) o += "\\u" + c.toString(16).padStart(4, "0");
    else o += ch;
  }
  return o + '"';
}
const goStringSlice = (a) => "[]string{\n" + a.map((s) => "\t" + goString(s) + ",\n").join("") + "}";

// ---- constants (evaluated) ----------------------------------------------
const topInits = new Map();
for (const d of ast.body) {
  if (d.type === "VariableDeclaration") {
    for (const v of d.declarations) topInits.set(v.id.name, src.slice(v.init.start, v.init.end));
  }
}
const evalConst = (name) => new Function(`return (${topInits.get(name)})`)();

const consts = {};
for (const n of [
  "WINDOW_PROP_MARKERS", "DOC_PROP_MARKERS", "NAV_OWN_PROP_MARKERS", "ATTR_SUBSTRING_MARKERS",
  "STACK_SUBSTRING_MARKERS", "WINDOW_PREFIX_MARKERS", "UA_TOKEN_MARKERS", "AGENT_MARKS", "MARK_ATTRS",
  "SENSITIVE_FIELDS", "MAX_BOUND_CODES", "WEBGL_VENDOR_MARKER", "WEBGL_RENDERER_MARKER", "PRODUCTSUB_GECKO",
  "SEQUENTUM_MARKER", "PROBE_FONT_STACKS", "CDP_PROBE", "COLLECTOR_HEAD", "COLLECTOR_TRACE", "COLLECTOR_TAIL",
  "WASM_PROBE", "NATIVE_PRELUDE", "VAR_LETTERS", "VAR_CHARS",
]) consts[n] = evalConst(n);
consts.RESERVED = [...evalConst("RESERVED")];

// ---- templates -----------------------------------------------------------
const FUNCS = ["buildProbe", "buildBlockChecks", "buildAgentScan", "buildClientScript", "generateInstrumentation"];
const templates = {};
for (const fnNode of ast.body) {
  const decl = fnNode.type === "ExportNamedDeclaration" ? fnNode.declaration : fnNode;
  if (decl?.type !== "FunctionDeclaration" || !FUNCS.includes(decl.id.name)) continue;
  const found = [];
  walk(decl, null, (n, parent) => {
    if (n.type === "TemplateLiteral" && parent?.type !== "TaggedTemplateExpression") found.push(n);
  });
  found.sort((a, b) => a.start - b.start);
  templates[decl.id.name] = found.map((t) => {
    const args = [];
    t.quasis.forEach((q, i) => {
      args.push(q.value.cooked);
      if (i < t.expressions.length) args.push(keyOf(t.expressions[i]));
    });
    return args;
  });
}
for (const f of FUNCS) if (!templates[f]) throw new Error(`function not found: ${f}`);

if (list) {
  for (const f of FUNCS) {
    templates[f].forEach((a, i) => {
      const keys = a.filter((_, j) => j % 2 === 1);
      console.log(`${f}[${i}] ${JSON.stringify(a[0].slice(0, 70))} keys=${JSON.stringify(keys)}`);
    });
  }
  process.exit(0);
}

// ---- output --------------------------------------------------------------
const goName = (s) => "instr" + s.toLowerCase().split("_").map((p) => p[0].toUpperCase() + p.slice(1)).join("");
const sha = crypto.createHash("sha256").update(SIGNALS).digest("hex");
const frameGlobals = consts.AGENT_MARKS.filter((m) => m[2]).map((m) => [m[0], m[2]]);

let go = `// Code generated by tools/capvectors/gen-templates.mjs from capjs-core ${pkgJson.version}; DO NOT EDIT.
//
// The values are the evaluated JavaScript constants and the cooked static text
// of the template literals of capjs-core's src/instrumentation.js
// (Apache-2.0, Copyright 2025 Tiago). tp(chunk, key, chunk, ...) lists the
// static chunks and the keys of the interpolated expressions in source order.

package capcore

const (
	instrSourceVersion = ${goString(pkgJson.version)}
	instrSignalsSHA256 = ${goString(sha)}
)

`;
for (const n of ["SENSITIVE_FIELDS", "WEBGL_VENDOR_MARKER", "WEBGL_RENDERER_MARKER", "PRODUCTSUB_GECKO", "SEQUENTUM_MARKER", "VAR_LETTERS", "VAR_CHARS", "CDP_PROBE", "WASM_PROBE", "COLLECTOR_HEAD", "COLLECTOR_TRACE", "COLLECTOR_TAIL", "NATIVE_PRELUDE"]) {
  go += `const ${goName(n)} = ${goString(consts[n])}\n\n`;
}
go += `const instrMaxBoundCodes = ${consts.MAX_BOUND_CODES}\n\n`;
for (const n of ["WINDOW_PROP_MARKERS", "DOC_PROP_MARKERS", "NAV_OWN_PROP_MARKERS", "ATTR_SUBSTRING_MARKERS", "STACK_SUBSTRING_MARKERS", "WINDOW_PREFIX_MARKERS", "UA_TOKEN_MARKERS", "PROBE_FONT_STACKS", "RESERVED"]) {
  go += `var ${goName(n)} = ${goStringSlice(consts[n])}\n\n`;
}
go += `// JSON of cfg fields and of the frame-global agent marks, exactly as JSON.stringify prints them.
const (
	instrCfgMarksJSON = ${goString(JSON.stringify(consts.AGENT_MARKS))}
	instrCfgAttrsJSON = ${goString(JSON.stringify(consts.MARK_ATTRS))}
	instrCfgSensJSON = ${goString(JSON.stringify(consts.SENSITIVE_FIELDS))}
	instrFrameGlobalsJSON = ${goString(JSON.stringify(frameGlobals))}
	instrFontStacksJSON = ${goString(JSON.stringify(consts.PROBE_FONT_STACKS))}
)

`;
for (const f of FUNCS) {
  go += `// Templates of ${f}, in source order of their opening backtick (nested ones included).\nvar instrTpl${f[0].toUpperCase() + f.slice(1)} = []tpl{\n`;
  templates[f].forEach((a, i) => {
    const keys = a.filter((_, j) => j % 2 === 1);
    go += `\t// [${i}]${keys.length ? " keys: " + keys.map((k) => JSON.stringify(k).replace(/\*\//g, "*\\/")).join(", ") : ""}\n`;
    go += `\ttp(${a.map(goString).join(", ")}),\n`;
  });
  go += "}\n\n";
}
go = execFileSync("gofmt", [], { input: go, encoding: "utf8", maxBuffer: 1 << 26 });
writeFileSync(new URL("instr_templates.go", outDir), go);
writeFileSync(
  new URL("instr_signals.js.txt", outDir),
  `// generated by tools/capvectors/gen-templates.mjs from capjs-core ${pkgJson.version} (Apache-2.0, Copyright 2025 Tiago), do not edit; the text after this line is SIGNALS verbatim\n${SIGNALS}`,
);
console.log(`wrote instr_templates.go (${go.length} bytes), instr_signals.js.txt (sha256 ${sha})`);
