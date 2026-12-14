// Writes internal/capcore/testdata/instr-canon-vectors.json: canonical-form and
// boundValues vectors produced by the ORIGINAL capjs-core 0.1.25 functions.
// Run: node gen-canon.mjs
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { instr, parseBoundRef, rng } from "./instr-lib.mjs";

const out = fileURLToPath(new URL("../../internal/capcore/testdata/instr-canon-vectors.json", import.meta.url));
const r = rng(0xca90);

const seen = new Set();
const canon = [];
const addD = (d) => {
  if (typeof d !== "string" || seen.has(d)) return;
  seen.add(d);
  let canonical = null;
  try {
    canonical = instr.serializeBound(JSON.parse(d));
  } catch {}
  canon.push({ d, ok: parseBoundRef(d) !== null, canon: canonical });
};

// Hand-written texts (parse / canonical-form edge cases).
const lits = [
  "0", "-0", "1", "-1", "1.5", "1e21", "1e+21", "1E21", "1e20", "123456789012345678901", "1e-7", "1e-6",
  "0.000001", "0.0000001", "1e400", "-1e400", "5e-324", "1.7976931348623157e308", "9007199254740991",
  "9007199254740992", "9007199254740993", "12345678901234567890", "0.1", "100", "1e2", "1.10", "1.0",
  "-1.5e-10", "0.30000000000000004", "4.35", "2.5e-5", "123e-20", "1.5e300", "01", "1.", ".5", "+1", "NaN",
  "Infinity", "0e0", "0.0", "-0.0", "1e+0", "100000000000000000000", "1000000000000000000000",
];
for (const l of lits) {
  addD(`{"a":${l}}`);
  addD(`[${l}]`);
  addD(`${l}`);
}
const texts = [
  `{}`, `[]`, `null`, `"x"`, `true`, ``, ` `, `{`, `{"a":1,}`, `{"a":1 }`, ` {"a":1}`, `{"a":1}\n`,
  `{"a" :1}`, `{"b":1,"a":2}`, `{"a":1,"a":2}`, `{"a":2,"a":1}`, `{"a":{"b":1,"b":2}}`,
  `{"__proto__":1}`, `{"a":{"__proto__":{}}}`, `{"constructor":1}`, `{"a":[{"prototype":1}]}`,
  `{"a":{"b":{"constructor":{"prototype":1}}}}`, `{"prototype":null}`,
  `{"0":1,"1":2}`, `{"1":1,"0":2}`, `{"10":1,"2":2}`, `{"2":2,"10":1}`, `{"2":1,"10":2,"a":3}`, `{"a":3,"2":1,"10":2}`,
  `{"01":1,"1":2}`, `{"1":2,"01":1}`, `{"4294967294":1,"4294967295":2,"1":3}`, `{"1":3,"4294967294":1,"4294967295":2}`,
  `{"4294967295":2,"4294967294":1}`, `{"-1":1,"0":2}`, `{"0":2,"-1":1}`, `{"1.5":1,"1":2}`, `{"":1,"0":2}`, `{"0":2,"":1}`,
  `{"é":1,"z":2}`, `{"z":2,"é":1}`, `{"\u{10000}":1,"￿":2}`, `{"￿":2,"\u{10000}":1}`,
  `{"":1,"\u{10000}":2}`, `{"\u{10000}":2,"":1}`, `{"日本":1,"abc":2}`, `{"abc":2,"日本":1}`,
  `{"A":1,"a":2,"B":3}`, `{"a":2,"A":1}`, `{"a b":1,"a":2}`,
  `{"a":"\\ud800"}`, `{"a":"\\ud800\\udc00"}`, `{"a":"\\udc00\\ud800"}`, `{"a":"\\ud800x"}`, `{"a":"x\\udc00"}`,
  `{"a":"\\uD800"}`, `{"\\ud800":1}`, `{"\\udc00":1,"\\ud800":2}`, `{"a":"\\ud83d\\ude00"}`, `{"a":"😀"}`,
  `{"a":"\\u0041"}`, `{"a":"A"}`, `{"a":"\\u0000"}`, `{"a":"\\u001f"}`, `{"a":"\\u001F"}`, `{"a":"\\u007f"}`, `{"a":"\u007f"}`,
  `{"a":"\\u2028"}`, `{"a":" "}`, `{"a":" "}`, `{"a":"\\/"}`, `{"a":"/"}`, `{"a":"\\b\\f\\n\\r\\t"}`,
  `{"a":"\\"\\\\"}`, `{"a":"<>&"}`, `{"a":"\\u003c"}`, `{"a":"\\x41"}`, `{"a":"\\u00zz"}`, `{"a":"\\u12"}`,
  `{"a":"\t"}`, `{"a":"\n"}`, `{"a":"\u0001"}`, `{"a":"unterminated}`, `{"a":'x'}`, `{a:1}`, `{"a":undefined}`,
  `{"a":[1,2,3]}`, `{"a":[1,,3]}`, `{"a":[1,2,]}`, `{"a":[]}`, `{"a":{}}`, `{"a":[null,true,false]}`,
  `{"a":[[[[[[[[[[1]]]]]]]]]]}`, `{"a":1}{"b":2}`, `{"a":1} x`, `﻿{"a":1}`, `{"a":1} `,
  `{"v":1,"el":5,"p":null,"vp":null,"hp":null,"ag":[],"ia":null,"bh":null}`,
  `{"ag":[],"bh":null,"el":5,"hp":null,"ia":null,"p":null,"v":1,"vp":null}`,
];
texts.forEach(addD);

// Random structures: canonical texts (accepted) plus text mutations (mostly rejected).
const keyPool = [
  "a", "b", "c", "A", "Z", "_", "0", "1", "2", "9", "10", "11", "100", "01", "007", "4294967294", "4294967295",
  "4294967296", "-1", "1e3", "é", "ß", "日本", "日", "\u{1F600}", "\u{10000}", "￿", "", "퟿", "\u0000",
  "\u001f", "\u007f", " ", "a\"b", "a\\b", "a/b", "\n", " ", "", "\ud800", "\udc00", "x\ud800y", "𐀀",
  "\udc00\ud800", "length", "toString", "hasOwnProperty", "__proto_", "proto", "constructor ", "key with spaces",
];
const strPool = [
  "", "a", "é", "日本語", "\u{1F600}", "\ud800", "\udc00", "𐀀", "a\ud800", "\"q\"", "back\\slash",
  "tab\t", "nl\n", "cr\r", "ff\f", "bs\b", "\u0000", "\u001f", "\u007f", "  ", "<script>&", "/", "�", "￿",
];
const numPool = [0, -0, 1, -1, 1.5, 0.1, 1e21, 1e-7, 1e-6, 123456789, 2 ** 53, 2 ** 53 + 2, 1e300, 5e-324, -2.5e-5, 4294967295, 0.30000000000000004];
function randValue(depth) {
  const t = r.int(0, depth > 3 ? 5 : 8);
  switch (t) {
    case 0: return null;
    case 1: return r.chance(0.5);
    case 2: return r.pick(numPool);
    case 3: return (r.next() - 0.5) * 10 ** r.int(-10, 25);
    case 4: case 5: return r.pick(strPool);
    case 6: case 7: return Array.from({ length: r.int(0, 4) }, () => randValue(depth + 1));
    default: {
      const o = {};
      const n = r.int(0, 6);
      for (let i = 0; i < n; i++) o[r.pick(keyPool)] = randValue(depth + 1);
      return o;
    }
  }
}
const mutate = (s) => {
  const m = r.int(0, 5);
  if (m === 0) return s.replace(":", ": ");
  if (m === 1) return s.replace(",", ", ");
  if (m === 2) return " " + s;
  if (m === 3) return s.replace(/\\u([0-9a-f]{4})/, (_, h) => "\\u" + h.toUpperCase());
  if (m === 4) return s.replace(/(\d+)(?=[,\]}])/, "$1.0");
  return s.replace(/"/, "\\u0022").slice(0, 1) === "{" ? s : s.slice(0, -1);
};
for (let i = 0; i < 150; i++) {
  const root = {};
  const n = r.int(0, 6);
  for (let j = 0; j < n; j++) root[r.pick(keyPool)] = randValue(0);
  const text = JSON.stringify(instr.canonicalize(root));
  addD(text);
  if (i % 2 === 0) addD(mutate(text));
  // unsorted key order straight from JSON.stringify (insertion order)
  addD(JSON.stringify(root));
}
// Random doubles (accepted when canonical; String(x) is canonical for finite x).
const buf = new DataView(new ArrayBuffer(8));
for (let i = 0; i < 120; i++) {
  buf.setUint32(0, Math.floor(r.next() * 2 ** 32));
  buf.setUint32(4, Math.floor(r.next() * 2 ** 32));
  const x = buf.getFloat64(0);
  if (Number.isFinite(x)) addD(`{"n":${x}}`);
  const y = (r.next() - 0.5) * 10 ** r.int(-12, 24);
  addD(`[${y},${Math.round(y)},${y / 3}]`);
}

// boundValues vectors: binding + d -> expected values (original function).
const bound = [];
const ds = ["", "{}", `{"v":1}`, "日本語\u{1F600}", "a\ud800\udc00b", "x".repeat(300), "é".repeat(50)];
for (let i = 0; i < 120; i++) {
  const binding = {
    pv: Array.from({ length: 4 }, () => r.int(-(2 ** 31), 2 ** 31 - 1)),
    sl: Array.from({ length: 4 }, () => r.int(100000, 999999)),
    hs: [r.int(0, 2 ** 31 - 1), r.int(0, 2 ** 31 - 1)],
    j: [r.int(0, 3), r.int(0, 3)],
  };
  if (i % 7 === 0) binding.pv = binding.pv.map((v) => v + 2 ** 31 * r.int(0, 1));
  const d = i < ds.length ? ds[i] : JSON.stringify(instr.canonicalize({ k: r.pick(strPool.filter((x) => x === x.toWellFormed())), n: r.pick(numPool), i }));
  bound.push({ binding, d, values: instr.boundValues(binding, d) });
}
writeFileSync(out, JSON.stringify({ canon, bound }));
console.log("canon", canon.length, "accepted", canon.filter((c) => c.ok).length, "bound", bound.length);
