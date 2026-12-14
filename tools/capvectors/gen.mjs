// Generates internal/capcore/testdata/vectors.json with the ORIGINAL
// capjs-core. Rerun: see README.md.
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { core, hashwx, cryptoJs, findNonce, hashFor, sha256Solve } from "./lib.mjs";

const out = fileURLToPath(new URL("../../internal/capcore/testdata/vectors.json", import.meta.url));

const SECRET = "capcore-test-secret-0123456789abcdef";
const OTHER_SECRET = "another-test-secret-abcdef0123456789";
const SCOPE = "example.com";
const TTL = 600000;
const OPTS = { hashwxDifficulty: 64, hashwxNoncesPerHash: 16, hashwxChallengeCount: 4, expiresMs: TTL, scope: SCOPE };

// ---- hash table ----------------------------------------------------------
const hashTable = new Map();
function record(seedHex, nonce, hash) {
  hashTable.set(`${seedHex}:${nonce}`, { seed: seedHex, nonce: String(nonce), hash: String(hash) });
}

// ---- challenges ----------------------------------------------------------
async function fresh(opts = OPTS) {
  const ch = await core.generateChallenge(SECRET, { ...opts });
  const specs = ch.challenges.filter((c) => c.protocol === "hashwx").map((c) => c.payload);
  const solved = [];
  const unsolved = [];
  for (const sp of specs) {
    solved.push(await findNonce(sp, true, record));
    unsolved.push(await findNonce(sp, false, record));
  }
  return { ch, specs, solved, unsolved, iat: ch.expires - TTL };
}

const q = (n) => `{"nonce":"${n}"}`;
const solsFor = (c, f = q) => c.solved.map((n) => f(n));

// ---- cases ---------------------------------------------------------------
const cases = [];
const seen = new Set(); // consumeNonce state, shared in case order like the Go store

// Records hash entries for every (challenge, parsable nonce) pair so a table
// Hasher can answer whatever Go asks.
async function recordPairs(c, solutionsRaw) {
  for (const raw of solutionsRaw) {
    let v;
    try { v = JSON.parse(raw); } catch { continue; }
    const cands = [];
    if (v && typeof v === "object" && !Array.isArray(v)) cands.push(v.nonce);
    for (const x of cands) {
      let nonce = null;
      if (typeof x === "string" && /^[0-9]{1,20}$/.test(x) && BigInt(x) < 1n << 64n) nonce = BigInt(x);
      else if (typeof x === "number" && Number.isSafeInteger(x) && x >= 0) nonce = BigInt(x);
      if (nonce === null) continue;
      for (const sp of c.specs) {
        const { seedHex, hash } = await hashFor(sp.c, sp.n, nonce);
        record(seedHex, nonce, hash);
      }
    }
  }
}

async function addCase(name, c, { token, solutionsRaw, tokenRaw, bodyText, scope = SCOPE, nowMs, goExpect } = {}) {
  nowMs ??= c.iat + 1000;
  if (!bodyText) {
    const tk = tokenRaw ?? JSON.stringify(token ?? c.ch.token);
    bodyText = `{"token":${tk}` + (solutionsRaw ? `,"solutions":[${solutionsRaw.join(",")}]` : "") + "}";
  }
  if (solutionsRaw) await recordPairs(c, solutionsRaw);
  const realNow = Date.now;
  Date.now = () => nowMs;
  let r;
  try {
    r = await core.validateChallenge(SECRET, JSON.parse(bodyText), {
      scope,
      consumeNonce: (sig) => (seen.has(sig) ? false : (seen.add(sig), true)),
    });
  } finally {
    Date.now = realNow;
  }
  const expect = { success: r.success, ...(r.success ? {} : { reason: r.reason }) };
  cases.push({ name, nowMs, scope, bodyText, expect, ...(goExpect ? { goExpect } : {}) });
}

const base = await fresh();
const ok = (n) => ({ success: false, reason: n });

// Each success case needs its own challenge: a success consumes the token.
async function success(name, mk, extra = {}) {
  const c = await fresh();
  await addCase(name, c, { solutionsRaw: mk(c), ...extra });
}
await success("valid_string_nonces", (c) => solsFor(c));
await success("valid_number_nonces", (c) => solsFor(c, (n) => `{"nonce":${n}}`));
await success("valid_leading_zero_strings", (c) => solsFor(c, (n) => `{"nonce":"000${n}"}`));
await success("valid_extra_fields_ignored", (c) => solsFor(c, (n) => `{"nonce":"${n}","x":1}`));
await success("valid_duplicate_key_last_wins", (c) =>
  solsFor(c, (n) => `{"nonce":"bad","nonce":"${n}"}`));
await success("valid_escaped_digits_string", (c) =>
  solsFor(c, (n) => `{"nonce":"\\u0030${n}"}`));
await success("upstream_accepts_exponent_number", (c) =>
  solsFor(c, (n) => `{"nonce":${n}e0}`), { goExpect: ok("invalid_solution") });
await success("upstream_accepts_fraction_number", (c) =>
  solsFor(c, (n) => `{"nonce":${n}.0}`), { goExpect: ok("invalid_solution") });

// at expiry boundary: exp == now is still valid upstream (exp < now fails)
{
  const c = await fresh();
  await addCase("valid_at_exact_expiry", c, { solutionsRaw: solsFor(c), nowMs: c.ch.expires });
}
// replay: same token twice
{
  const c = await fresh();
  await addCase("replay_first", c, { solutionsRaw: solsFor(c) });
  await addCase("replay_second", c, { solutionsRaw: solsFor(c) });
}

// failures that reuse one challenge (nothing consumed)
const c0 = base;
const good = solsFor(c0);
await addCase("expired", c0, { solutionsRaw: good, nowMs: c0.ch.expires + 1 });
await addCase("wrong_scope", c0, { solutionsRaw: good, scope: "other.example" });
await addCase("count_short", c0, { solutionsRaw: good.slice(0, 3) });
await addCase("count_long", c0, { solutionsRaw: [...good, good[0]] });
await addCase("empty_solutions", c0, { solutionsRaw: [] });
await addCase("wrong_nonce_first", c0, { solutionsRaw: [q(c0.unsolved[0]), ...good.slice(1)] });
await addCase("wrong_nonce_last", c0, { solutionsRaw: [...good.slice(0, 3), q(c0.unsolved[3])] });
await addCase("swapped_solutions", c0, { solutionsRaw: [good[1], good[0], good[2], good[3]] });

const s0 = c0.solved[0];
const nonceForms = {
  negative_string: `"-1"`, plus_prefix: `"+${s0}"`, leading_space: `" ${s0}"`, trailing_space: `"${s0} "`,
  trailing_newline: `"${s0}\\n"`, exponent_string: `"1e3"`, hex_string: `"0x10"`, empty_string: `""`,
  non_digits: `"abc"`, u64_overflow: `"18446744073709551616"`, u64_max: `"18446744073709551615"`,
  too_long_zero_padded: `"000000000000000000001"`, null_nonce: `null`, bool_nonce: `true`,
  object_nonce: `{}`, array_nonce: `[]`, negative_number: `-1`, negative_zero_number: `-0`, float_number: `1.5`,
  above_safe_integer_number: `9007199254740993`,
};
for (const [name, raw] of Object.entries(nonceForms)) {
  await addCase(`nonce_${name}`, c0, { solutionsRaw: [`{"nonce":${raw}}`, ...good.slice(1)] });
}
const solForms = {
  number: `5`, null_solution: `null`, string: `"x"`, array: `[]`, empty_object: `{}`, wrong_key: `{"Nonce":"5"}`, bool: `true`,
};
for (const [name, raw] of Object.entries(solForms)) {
  await addCase(`solution_${name}`, c0, { solutionsRaw: [raw, ...good.slice(1)] });
}

// token / body shape
const tk = c0.ch.token;
const [h, p, sgn] = tk.split(".");
const flip = (s, i) => s.slice(0, i) + (s[i] === "A" ? "B" : "A") + s.slice(i + 1);
const otherSecretToken = (await core.generateChallenge(OTHER_SECRET, { ...OPTS })).token;
const tokenCases = {
  tampered_signature: `${h}.${p}.${flip(sgn, 0)}`,
  tampered_payload: `${h}.${flip(p, 10)}.${sgn}`,
  tampered_header: `${flip(h, 3)}.${p}.${sgn}`,
  other_secret: otherSecretToken,
  two_segments: `${h}.${p}`,
  one_segment: h,
  four_segments: `${tk}.x`,
  empty_signature: `${h}.${p}.`,
  empty_payload: `${h}..${sgn}`,
  leading_dot: `.${p}.${sgn}`,
  padded_signature: `${h}.${p}.${sgn}=`,
  garbage: "not a token",
};
for (const [name, token] of Object.entries(tokenCases)) {
  await addCase(`token_${name}`, c0, { token, solutionsRaw: good });
}
await addCase("missing_token_empty", c0, { token: "", solutionsRaw: good });
await addCase("missing_token_absent", c0, { bodyText: `{"solutions":[${good.join(",")}]}` });
await addCase("missing_token_number", c0, { bodyText: `{"token":5,"solutions":[${good.join(",")}]}` });
await addCase("missing_solutions_absent", c0, { solutionsRaw: undefined });
await addCase("missing_solutions_null", c0, { bodyText: `{"token":"${tk}","solutions":null}` });
await addCase("missing_solutions_string", c0, { bodyText: `{"token":"${tk}","solutions":"x"}` });
await addCase("missing_solutions_object", c0, { bodyText: `{"token":"${tk}","solutions":{}}` });
await addCase("invalid_body_null", c0, { bodyText: "null" });
await addCase("invalid_body_number", c0, { bodyText: "5" });
await addCase("invalid_body_string", c0, { bodyText: `"x"` });

// other formats / protocols: upstream accepts, this port does not support them
{
  const ch = await core.generateChallenge(SECRET, {
    format: 2, protocols: ["sha256-pow"], challengeCount: 2, challengeSize: 4, challengeDifficulty: 1, expiresMs: TTL, scope: SCOPE,
  });
  const sols = ch.challenges.map((c) => `{"nonce":${sha256Solve(c.payload)}}`);
  await addCase("unsupported_protocol_sha256pow", { specs: [], iat: ch.expires - TTL }, {
    token: ch.token, solutionsRaw: sols, goExpect: ok("invalid_solution"),
  });
  const v1 = await core.generateChallenge(SECRET, { format: 1, challengeCount: 2, challengeSize: 4, challengeDifficulty: 1, expiresMs: TTL, scope: SCOPE });
  await addCase("unsupported_format1", { specs: [], iat: v1.expires - TTL }, {
    token: v1.token, solutionsRaw: ["0", "0"], goExpect: ok("invalid_token"),
  });
}

// ---- mint parameter vectors ----------------------------------------------
const mint = [];
for (const [difficulty, count, n] of [
  [64, 4, 16], [400000, 4, 65536], [10, 4, 1], [3, 4, 1], [1, 4, 1], [1000, 3, 7], [1_000_000_000, 64, 1_048_576],
  [1_000_000_000, 1, 1], [5, 2, 1], [7, 2, 1], [2, 64, 2], [95, 64, 3],
]) {
  const m = hashwx.mintHashwxChallenges({ hashwxDifficulty: difficulty, hashwxNoncesPerHash: n, hashwxChallengeCount: count });
  mint.push({ difficulty, count, noncesPerHash: n, each: m[0].payload.d, n: m[0].payload.n, length: m.length });
}
const mintInvalid = [
  { difficulty: 0, count: 4, noncesPerHash: 1 }, { difficulty: 1_000_000_001, count: 4, noncesPerHash: 1 },
  { difficulty: 10, count: 0, noncesPerHash: 1 }, { difficulty: 10, count: 65, noncesPerHash: 1 },
  { difficulty: 10, count: 4, noncesPerHash: 0 }, { difficulty: 10, count: 4, noncesPerHash: 1_048_577 },
].map((v) => {
  let throws = false;
  try { hashwx.mintHashwxChallenges({ hashwxDifficulty: v.difficulty, hashwxNoncesPerHash: v.noncesPerHash, hashwxChallengeCount: v.count }); } catch { throws = true; }
  return { ...v, throws };
});

// ---- raw JWT / GCM vectors -----------------------------------------------
const jwtPayloads = [
  { f: 2, n: "abc", exp: 1700000000000, iat: 1699999400000, ev: "x", sk: "example.com" },
  { f: 2, n: "u", exp: 1, iat: 2, ev: "e", sk: "bücher.example <&> " },
  { x: [1, 2, { y: null }] },
];
const jwt = jwtPayloads.map((pl) => {
  const payloadJson = JSON.stringify(pl);
  const token = cryptoJs.jwtSign(payloadJson, SECRET);
  const [hh, pp, ss] = token.split(".");
  return {
    secret: SECRET, payloadJson, token,
    sigHex: cryptoJs.jwtSigHex(token),
    tampered: [
      `${hh}.${pp}.${flip(ss, 0)}`, `${hh}.${flip(pp, 2)}.${ss}`, `${hh}.${pp}`, `${hh}.${pp}.${ss}.x`,
      `${hh}.${pp}.${ss}=`, cryptoJs.jwtSign(payloadJson, OTHER_SECRET),
    ],
  };
});

const gcmData = [{ expected: [{ protocol: "hashwx", c: "00".repeat(32), d: 16, n: 16 }] }, { a: "ü<>&" }, {}];
const gcm = gcmData.map((data) => {
  const blob = cryptoJs.encryptGcm(data, SECRET, "cap:fmt2-v1");
  const raw = Buffer.from(blob, "base64url");
  const mutate = (i) => { const b = Buffer.from(raw); b[i] ^= 1; return b.toString("base64url"); };
  return {
    secret: SECRET, info: "cap:fmt2-v1", plaintext: JSON.stringify(data), blob,
    wrongInfoDecrypts: cryptoJs.decryptGcm(blob, SECRET, "cap:enc-v1") !== null,
    tampered: [mutate(0), mutate(12), mutate(28 > raw.length - 1 ? raw.length - 1 : 28), raw.subarray(0, 27).toString("base64url")],
    tamperedOk: [mutate(0), mutate(12), mutate(raw.length - 1)].map((b) => cryptoJs.decryptGcm(b, SECRET, "cap:fmt2-v1") !== null),
  };
});

writeFileSync(out, JSON.stringify({
  generator: { package: "capjs-core", version: "0.1.25" },
  secret: SECRET, scope: SCOPE, otherSecret: OTHER_SECRET,
  difficulty: 64, count: 4, noncesPerHash: 16, challengeTtlMs: TTL,
  hashes: [...hashTable.values()], cases, mint, mintInvalid, jwt, gcm,
}, null, 1) + "\n");
console.log(`wrote ${out}: ${cases.length} cases, ${hashTable.size} hash entries`);
