// Instrumentation handler with fake document/window/iframe and mock timers.
import assert from "node:assert/strict";
import { deflateRawSync } from "node:zlib";
import { test, mock } from "node:test";
import { instrumentation } from "../assets/protocol-instrumentation.js";
import { run } from "../assets/flow.js";

const ORIGIN = "https://example.test";
const blobOf = (text) => deflateRawSync(Buffer.from(text)).toString("base64");

function makeEnv({ pageNonce = "PAGENONCE" } = {}) {
  const listeners = new Set();
  const posted = [];
  const contentWindow = { onload: null, postMessage: (m, o) => posted.push([m, o]) };
  const iframe = {
    attrs: {}, className: "", srcdoc: "", removed: false, loadHandlers: [],
    contentWindow,
    contentDocument: { querySelector: () => ({}) },
    setAttribute(k, v) { this.attrs[k] = v; },
    addEventListener(t, h) { if (t === "load") this.loadHandlers.push(h); },
    remove() { this.removed = true; },
  };
  const document = {
    querySelector: (sel) => (sel === "script[nonce]" ? { nonce: pageNonce } : null),
    createElement: () => iframe,
    documentElement: { children: [], appendChild(el) { this.children.push(el); } },
  };
  const window = {
    location: { origin: ORIGIN },
    addEventListener: (t, h) => t === "message" && listeners.add(h),
    removeEventListener: (t, h) => t === "message" && listeners.delete(h),
  };
  const send = (data, over = {}) => {
    for (const h of [...listeners]) h({ source: contentWindow, origin: ORIGIN, data, ...over });
  };
  return { env: { document, window }, iframe, listeners, posted, send, contentWindow };
}

const tick = () => new Promise((r) => setImmediate(r));
const started = async (blobText = "console.log(1)", opts) => {
  const t = makeEnv(opts);
  const ctx = await instrumentation.prepare([{ payload: { blob: blobOf(blobText) } }], t.env);
  const solving = instrumentation.solve({}, ctx);
  while (!t.iframe.srcdoc) await tick();
  return { ...t, ctx, solving };
};

test("builds a hidden same-origin srcdoc iframe with the page nonce", async () => {
  const t = await started("var a=1;");
  assert.equal(t.iframe.attrs.sandbox, "allow-scripts allow-same-origin");
  assert.equal(t.iframe.className, "cp-instr-frame");
  assert.equal(t.iframe.attrs.style, undefined);
  assert.match(t.iframe.srcdoc, /<script nonce="PAGENONCE">var a=1;\n<\/script>/);
  assert.equal(t.env.document.documentElement.children[0], t.iframe);
  instrumentation.dispose(t.ctx);
});

test("escapes </script and <!-- in the script text", async () => {
  const t = await started('var s="</script><!--";');
  const body = t.iframe.srcdoc.slice(t.iframe.srcdoc.indexOf("<script"), -"</script></body></html>".length);
  assert.equal(body.match(/<\/script/gi), null);
  assert.equal(body.includes("<!--"), false);
  instrumentation.dispose(t.ctx);
});

test("ready -> finalize with the announced nonce; result passes through unchanged", async () => {
  const t = await started();
  t.send({ type: "cap:ready", nonce: "n1", observe: false });
  assert.deepEqual(t.posted, [[{ type: "cap:finalize", nonce: "n1" }, ORIGIN]]);
  t.send({ type: "cap:instr", nonce: "n1", early: true, result: { i: "early", state: {}, d: "" } });
  const result = { i: "n1", state: { a: 1 }, d: "{}" };
  t.send({ type: "cap:instr", nonce: "n1", result });
  assert.deepEqual(await t.solving, { instr: result });
  assert.equal(t.iframe.removed, true);
  assert.equal(t.listeners.size, 0);
  instrumentation.dispose(t.ctx);
});

test("finalize is sent even if ready arrives before solve()", async () => {
  const t = makeEnv();
  const ctx = await instrumentation.prepare([{ payload: { blob: blobOf("x") } }], t.env);
  while (!t.iframe.srcdoc) await tick();
  t.send({ type: "cap:ready", nonce: "n1" });
  assert.equal(t.posted.length, 0);
  const solving = instrumentation.solve({}, ctx);
  assert.equal(t.posted.length, 1);
  t.send({ type: "cap:instr", nonce: "n1", result: { i: "n1", state: {}, d: "" } });
  await solving;
  instrumentation.dispose(ctx);
});

test("foreign source, wrong origin, early result and wrong nonce are ignored", async () => {
  const t = await started();
  t.send({ type: "cap:instr", nonce: "n1", result: { i: "x" } }); // before ready
  t.send({ type: "cap:ready", nonce: "n1" }, { source: {} });
  t.send({ type: "cap:ready", nonce: "n1" }, { origin: "https://evil.test" });
  assert.equal(t.posted.length, 0);
  t.send({ type: "cap:ready", nonce: "n1" });
  t.send({ type: "cap:ready", nonce: "n2" }); // second ready is ignored
  t.send({ type: "cap:instr", nonce: "other", result: { i: "x" } });
  t.send({ type: "cap:instr", nonce: "n1", result: { i: "x" } }, { source: {} });
  t.send({ type: "cap:instr", nonce: "n1", result: { i: "x" } }, { origin: "null" });
  t.send("garbage");
  const result = { i: "n1", state: {}, d: "{}" };
  t.send({ type: "cap:instr", nonce: "n1", result });
  assert.deepEqual(await t.solving, { instr: result });
  instrumentation.dispose(t.ctx);
});

test("cap:error maps known reasons, unknown ones to script_failed; may precede ready", async () => {
  for (const [reason, want] of [["natives_tampered", "natives_tampered"], ["env_failed", "env_failed"],
    ["csp_blocked", "csp_blocked"], ["nonsense", "script_failed"]]) {
    const t = await started();
    t.send({ type: "cap:error", nonce: "n1", reason });
    assert.deepEqual(await t.solving, { error: want });
    instrumentation.dispose(t.ctx);
  }
  const t = await started();
  t.send({ type: "cap:ready", nonce: "n1" });
  t.send({ type: "cap:error", nonce: "bad", reason: "env_failed" });
  t.send({ type: "cap:error", nonce: "n1", reason: "env_failed" });
  assert.deepEqual(await t.solving, { error: "env_failed" });
});

test("blocked -> {blocked:true}; empty result -> {timeout:true}", async () => {
  let t = await started();
  t.send({ type: "cap:ready", nonce: "n1" });
  t.send({ type: "cap:instr", nonce: "n1", result: "", blocked: true, blockReason: "automated_browser" });
  assert.deepEqual(await t.solving, { blocked: true });
  t = await started();
  t.send({ type: "cap:ready", nonce: "n1" });
  t.send({ type: "cap:instr", nonce: "n1", result: "" });
  assert.deepEqual(await t.solving, { timeout: true });
});

test("20 s after finalize without result -> {timeout:true}, cleaned up", async (c) => {
  c.mock.timers.enable({ apis: ["setTimeout"] });
  const t = await started();
  t.send({ type: "cap:ready", nonce: "n1" });
  c.mock.timers.tick(19999);
  assert.equal(t.iframe.removed, false);
  c.mock.timers.tick(1);
  assert.deepEqual(await t.solving, { timeout: true });
  assert.equal(t.iframe.removed, true);
  assert.equal(t.listeners.size, 0);
});

test("csp_blocked: script never ran and no ready within 250 ms", async (c) => {
  c.mock.timers.enable({ apis: ["setTimeout"] });
  const t = await started();
  t.iframe.loadHandlers.forEach((h) => h()); // contentWindow.onload === null
  c.mock.timers.tick(249);
  assert.equal(t.iframe.removed, false);
  c.mock.timers.tick(1);
  assert.deepEqual(await t.solving, { error: "csp_blocked" });
});

test("no csp_blocked if the script ran or announced ready in time", async (c) => {
  c.mock.timers.enable({ apis: ["setTimeout"] });
  let t = await started();
  t.contentWindow.onload = () => {};
  t.iframe.loadHandlers.forEach((h) => h());
  c.mock.timers.tick(1000);
  assert.equal(t.iframe.removed, false);
  instrumentation.dispose(t.ctx);

  t = await started();
  t.iframe.loadHandlers.forEach((h) => h());
  t.send({ type: "cap:ready", nonce: "n1" });
  c.mock.timers.tick(1000);
  assert.equal(t.iframe.removed, false);
  instrumentation.dispose(t.ctx);
});

test("dispose removes iframe, listener and timer; result is {timeout:true}", async (c) => {
  c.mock.timers.enable({ apis: ["setTimeout"] });
  const t = await started();
  instrumentation.dispose(t.ctx);
  assert.equal(t.iframe.removed, true);
  assert.equal(t.listeners.size, 0);
  assert.deepEqual(await t.solving, { timeout: true });
  c.mock.timers.tick(30000); // no pending timer left
});

test("decode failure -> {timeout:true}, no iframe", async () => {
  for (const blob of ["!!!not-base64!!!", Buffer.from("plain text, not deflate").toString("base64")]) {
    const t = makeEnv();
    const ctx = await instrumentation.prepare([{ payload: { blob } }], t.env);
    assert.deepEqual(await instrumentation.solve({}, ctx), { timeout: true });
    assert.equal(t.env.document.documentElement.children.length, 0);
    instrumentation.dispose(ctx);
  }
});

test("decompressed size is capped at 1 MiB", async () => {
  const ok = await started("/*" + "a".repeat(1024 * 1024 - 100) + "*/");
  instrumentation.dispose(ok.ctx);
  const t = makeEnv();
  const ctx = await instrumentation.prepare([{ payload: { blob: blobOf("a".repeat(1024 * 1024 + 1)) } }], t.env);
  assert.deepEqual(await instrumentation.solve({}, ctx), { timeout: true });
  assert.equal(t.env.document.documentElement.children.length, 0);
  instrumentation.dispose(ctx);
});

test("malformed challenges are fatal", async () => {
  const t = makeEnv();
  for (const ch of [[], [{ payload: {} }], [{ payload: { blob: 5 } }], [{ payload: { blob: "" } }],
    [{ payload: { blob: "a" } }, { payload: { blob: "a" } }]]) {
    await assert.rejects(instrumentation.prepare(ch, t.env), { kind: "fatal" });
  }
});

test("flow: instrumentation runs next to a hashwx fake and both solutions are redeemed", async () => {
  const t = makeEnv();
  const order = [];
  const hashwx = {
    async prepare() { order.push("hashwx.prepare"); return {}; },
    async solve() { order.push("hashwx.solve"); return { nonce: 7 }; },
    dispose() { order.push("hashwx.dispose"); },
  };
  const result = { i: "n1", state: {}, d: "{}" };
  let redeemed;
  const deps = {
    api: {
      challenge: async () => ({ token: "tok", challenges: [
        { protocol: "hashwx", payload: {} },
        { protocol: "instrumentation", payload: { blob: blobOf("x") } },
      ] }),
      redeem: async (_t, s) => { redeemed = s; return "/ok"; },
    },
    handlers: { hashwx, instrumentation },
    env: t.env, state: "S",
    ui: { status() {}, progress() {}, reset() {} },
    texts: {},
  };
  const running = run(deps, async () => {});
  while (!t.iframe.srcdoc) await tick();
  t.send({ type: "cap:ready", nonce: "n1" });
  t.send({ type: "cap:instr", nonce: "n1", result });
  assert.deepEqual(await running, { outcome: "success", returnTo: "/ok" });
  assert.deepEqual(redeemed, [{ nonce: 7 }, { instr: result }]);
  assert.equal(t.iframe.removed, true);
});

test("observe: early result ignored, finalize only on solve(), final result required", async () => {
  const t = makeEnv();
  const ctx = await instrumentation.prepare([{ payload: { blob: blobOf("x") } }], t.env);
  while (!t.iframe.srcdoc) await tick();
  t.send({ type: "cap:ready", nonce: "n1", observe: true });
  t.send({ type: "cap:instr", nonce: "n1", early: true, result: { i: "n1", bh: null } });
  await tick();
  assert.equal(t.posted.length, 0); // not finalized before solve()
  const solving = instrumentation.solve({}, ctx);
  assert.deepEqual(t.posted[0][0], { type: "cap:finalize", nonce: "n1" });
  t.send({ type: "cap:instr", nonce: "n1", early: true, result: { i: "n1", bh: null } });
  const result = { i: "n1", state: {}, d: "{}", bh: { a: null } };
  t.send({ type: "cap:instr", nonce: "n1", result });
  assert.deepEqual(await solving, { instr: result });
});

test("no observe: a result without finalize is accepted and later solve() returns it", async () => {
  const t = makeEnv();
  const ctx = await instrumentation.prepare([{ payload: { blob: blobOf("x") } }], t.env);
  while (!t.iframe.srcdoc) await tick();
  const result = { i: "n1", state: {}, d: "{}" };
  t.send({ type: "cap:ready", nonce: "n1", observe: false });
  t.send({ type: "cap:instr", nonce: "n1", result });
  assert.deepEqual(await instrumentation.solve({}, ctx), { instr: result });
});

test("observe: solve() before ready waits, finalizes at ready; early only -> 20 s timeout", async (c) => {
  c.mock.timers.enable({ apis: ["setTimeout"] });
  const t = await started();
  assert.equal(t.posted.length, 0);
  t.send({ type: "cap:ready", nonce: "n1", observe: true });
  assert.equal(t.posted.length, 1);
  t.send({ type: "cap:instr", nonce: "n1", early: true, result: { i: "n1", bh: null } });
  c.mock.timers.tick(20000);
  assert.deepEqual(await t.solving, { timeout: true });
});
