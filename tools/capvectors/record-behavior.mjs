// Records REAL behavior traces: the original capjs-core generator (behavior
// on, observe mode) is run in Chromium and Firefox (playwright-core, browsers
// from ~/.cache/ms-playwright) like the widget does: srcdoc iframe inside a
// shadow root that holds a `.captcha-trigger`, ready -> interaction ->
// finalize -> result. The interactions are synthetic Playwright input (mouse
// with steps, click only, typing, touch, keyboard activation, scroll,
// untrusted events); no personal data.
//
//   node record-behavior.mjs out.json
//
// The output is consumed by gen-behavior.mjs (--real out.json). Traces are not
// deterministic; regenerate only on purpose.
import http from "node:http";
import { writeFileSync } from "node:fs";
import { chromium, firefox } from "playwright-core";
import { core } from "./lib.mjs";
import { rng } from "./instr-lib.mjs";

const SECRET = "behavior-record-secret-0123456789abcdef";
const ENGINES = { chromium, firefox };
const r = rng(20260101);

const server = http.createServer((_req, res) => {
  res.setHeader("content-type", "text/html; charset=utf-8");
  res.end("<!doctype html><html><head><meta charset=utf-8><title>cap</title></head><body style='margin:0;height:3000px'><input id=in1 style='position:absolute;left:20px;top:300px;width:300px'><div id=host></div></body></html>");
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const url = `http://127.0.0.1:${server.address().port}/`;

async function mintBlob() {
  const ch = await core.generateChallenge(SECRET, {
    format: 2, scope: "example.com", expiresMs: 600000,
    hashwxDifficulty: 8, hashwxNoncesPerHash: 16, hashwxChallengeCount: 1,
    instrumentation: { obfuscationLevel: 2 },
    behavior: { requireInteraction: false },
  });
  return ch.challenges.find((c) => c.protocol !== "hashwx").payload.blob;
}

// Page side: shadow host with trigger + the instrumentation iframe (the same
// structure cap-widget builds). Resolves once the script sent cap:ready.
async function setup(page, blob) {
  await page.evaluate(async (blob) => {
    async function inflate(bytes) {
      const ds = new DecompressionStream("deflate-raw");
      const w = ds.writable.getWriter();
      w.write(bytes).catch(() => {}); w.close().catch(() => {});
      return new Uint8Array(await new Response(ds.readable).arrayBuffer());
    }
    const bin = atob(blob);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const scriptText = new TextDecoder().decode(await inflate(bytes));
    const host = document.getElementById("host");
    host.style.cssText = "position:absolute;left:400px;top:120px;width:260px;height:70px";
    const shadow = host.attachShadow({ mode: "open" });
    const trg = document.createElement("div");
    trg.className = "captcha-trigger";
    trg.tabIndex = 0;
    trg.style.cssText = "position:absolute;left:0;top:0;width:260px;height:70px;background:#ddd";
    shadow.appendChild(trg);
    window.__cap = { ready: null, final: null, nonce: null, iframe: null };
    window.__cap.ready = new Promise((res) => { window.__capReady = res; });
    window.__cap.final = new Promise((res) => { window.__capFinal = res; });
    window.addEventListener("message", (ev) => {
      const d = ev.data;
      if (!d || typeof d !== "object" || ev.source !== window.__cap.iframe?.contentWindow) return;
      if (d.type === "cap:ready") { window.__cap.nonce = d.nonce; window.__cap.observe = d.observe; window.__capReady(); }
      else if (d.type === "cap:instr" && d.early !== true) window.__capFinal(d.blocked ? { blocked: true } : d.result);
      else if (d.type === "cap:error") window.__capFinal({ error: d.reason });
    });
    const iframe = document.createElement("iframe");
    iframe.setAttribute("sandbox", "allow-scripts allow-same-origin");
    iframe.style.cssText = "position:absolute;width:1px;height:1px;top:-9999px;left:-9999px;border:none;opacity:0;pointer-events:none;";
    iframe.srcdoc = `<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body><script>${scriptText}\n</scr` + `ipt></body></html>`;
    window.__cap.iframe = iframe;
    shadow.appendChild(iframe);
    await window.__cap.ready;
  }, blob);
}

async function finalize(page) {
  return page.evaluate(async () => {
    window.__cap.iframe.contentWindow.postMessage({ type: "cap:finalize", nonce: window.__cap.nonce }, "*");
    return await Promise.race([window.__cap.final, new Promise((res) => setTimeout(() => res({ timeout: true }), 15000))]);
  });
}

const sleep = (page, ms) => page.waitForTimeout(ms);
const TRG = { x: 400, y: 120, w: 260, h: 70 };
const jit = (v, a) => v + (r.next() - 0.5) * 2 * a;

// Cubic Bezier point.
function bez(p0, p1, p2, p3, t) {
  const u = 1 - t;
  return [
    u * u * u * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t * t * t * p3[0],
    u * u * u * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t * t * t * p3[1],
  ];
}

async function humanPath(page, from, to, n) {
  const p1 = [jit(from[0] + (to[0] - from[0]) / 3, 80), jit(from[1] + (to[1] - from[1]) / 3, 80)];
  const p2 = [jit(from[0] + 2 * (to[0] - from[0]) / 3, 60), jit(from[1] + 2 * (to[1] - from[1]) / 3, 60)];
  await page.mouse.move(from[0], from[1]);
  for (let i = 1; i <= n; i++) {
    const t = i / n;
    const e = t * t * (3 - 2 * t);
    const [x, y] = bez(from, p1, p2, to, e);
    await page.mouse.move(x + (r.next() - 0.5), y + (r.next() - 0.5));
    await sleep(page, 6 + Math.floor(r.next() * 14));
  }
}

const tx = () => TRG.x + 10 + r.next() * (TRG.w - 20);
const ty = () => TRG.y + 10 + r.next() * (TRG.h - 20);
const center = () => [TRG.x + TRG.w / 2, TRG.y + TRG.h / 2];

const SCENARIOS = {
  idle: async (page) => { await sleep(page, 400); },
  click_only: async (page) => { await sleep(page, 400); await page.mouse.click(...center()); },
  click_only_offcenter: async (page) => { await sleep(page, 400); await page.mouse.click(tx(), ty()); },
  click_delay: async (page) => { await sleep(page, 400); await page.mouse.click(...center(), { delay: 90 }); },
  move1_click: async (page) => { await sleep(page, 400); await page.mouse.move(...center()); await page.mouse.down(); await page.mouse.up(); },
  steps5: async (page) => { await sleep(page, 400); await page.mouse.move(40, 500); await page.mouse.move(...center(), { steps: 5 }); await page.mouse.down(); await sleep(page, 70); await page.mouse.up(); },
  steps10: async (page) => { await sleep(page, 400); await page.mouse.move(100, 600); await page.mouse.move(tx(), ty(), { steps: 10 }); await page.mouse.down(); await page.mouse.up(); },
  steps25: async (page) => { await sleep(page, 400); await page.mouse.move(700, 500); await page.mouse.move(tx(), ty(), { steps: 25 }); await page.mouse.click(tx(), ty()); },
  steps60_center: async (page) => { await sleep(page, 400); await page.mouse.move(20, 20); await page.mouse.move(...center(), { steps: 60 }); await page.mouse.down(); await sleep(page, 100); await page.mouse.up(); },
  human: async (page) => { await sleep(page, 500); await humanPath(page, [60, 560], [tx(), ty()], 30); await sleep(page, 90); await page.mouse.down(); await sleep(page, 80 + Math.floor(r.next() * 60)); await page.mouse.up(); },
  human_slow: async (page) => { await sleep(page, 600); await humanPath(page, [700, 40], [tx(), ty()], 45); await sleep(page, 250); await page.mouse.down(); await sleep(page, 110); await page.mouse.up(); },
  human_idle: async (page) => { await sleep(page, 3500); await humanPath(page, [100, 450], [tx(), ty()], 20); await page.mouse.down(); await sleep(page, 95); await page.mouse.up(); },
  wander: async (page) => {
    await sleep(page, 400);
    for (let k = 0; k < 4; k++) await humanPath(page, [r.int(0, 900), r.int(250, 650)], [r.int(0, 900), r.int(250, 650)], 8);
  },
  type_fast: async (page) => { await page.click("#in1"); await page.keyboard.type("Hello synthetic typing", { delay: 5 }); await sleep(page, 100); },
  type_mid: async (page) => { await page.click("#in1"); await page.keyboard.type("Hello synthetic typing", { delay: 55 }); await sleep(page, 100); },
  type_human: async (page) => {
    await page.click("#in1");
    for (const ch of "The quick brown fox jumps") { await page.keyboard.press(ch === " " ? "Space" : ch, { delay: 40 + Math.floor(r.next() * 70) }); await sleep(page, 30 + Math.floor(r.next() * 180)); }
  },
  type_shift: async (page) => { await page.click("#in1"); await page.keyboard.type("Hello World ABC Def", { delay: 60 }); },
  type_then_click: async (page) => { await page.click("#in1"); await page.keyboard.type("abcdefgh", { delay: 70 }); await humanPath(page, [300, 310], [tx(), ty()], 18); await page.mouse.down(); await sleep(page, 85); await page.mouse.up(); },
  key_activate: async (page) => { await sleep(page, 300); await page.evaluate(() => document.getElementById("host").shadowRoot.querySelector(".captcha-trigger").focus()); await page.keyboard.press("Enter", { delay: 60 }); },
  key_space: async (page) => { await sleep(page, 300); await page.evaluate(() => document.getElementById("host").shadowRoot.querySelector(".captcha-trigger").focus()); await page.keyboard.press("Space", { delay: 5 }); },
  scroll_wheel: async (page) => { await sleep(page, 300); await page.mouse.move(300, 400); await page.mouse.wheel(0, 400); await sleep(page, 200); await page.mouse.move(...center(), { steps: 12 }); await page.mouse.click(...center()); },
  scroll_script: async (page) => { await sleep(page, 1300); await page.evaluate(() => window.scrollTo(0, 500)); await sleep(page, 200); await page.mouse.move(tx(), ty(), { steps: 6 }); await page.mouse.click(tx(), ty()); },
  untrusted_click: async (page) => {
    await sleep(page, 300);
    await page.evaluate(() => {
      const t = document.getElementById("host").shadowRoot.querySelector(".captcha-trigger");
      t.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, composed: true, clientX: 500, clientY: 150, button: 0 }));
      t.dispatchEvent(new PointerEvent("pointerup", { bubbles: true, composed: true }));
      t.click();
    });
  },
  untrusted_input: async (page) => {
    await sleep(page, 300);
    await page.evaluate(() => { const i = document.getElementById("in1"); i.value = "x"; i.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: "x" })); document.dispatchEvent(new KeyboardEvent("keydown", { key: "a" })); });
    await page.mouse.click(...center());
  },
  tap: async (page) => { await sleep(page, 400); await page.touchscreen.tap(tx(), ty()); },
  tap_center: async (page) => { await sleep(page, 400); await page.touchscreen.tap(...center()); },
  hover_then_click: async (page) => { await sleep(page, 400); await page.mouse.move(...center()); await sleep(page, 300); await page.mouse.click(...center(), { delay: 50 }); },
  dblclick: async (page) => { await sleep(page, 400); await page.mouse.move(tx(), ty(), { steps: 4 }); await page.mouse.dblclick(tx(), ty()); },
  right_click: async (page) => { await sleep(page, 400); await page.mouse.click(...center(), { button: "right" }); },
};

const PLAN = [
  // [engine, context options label, scenarios, repeat]
  ["chromium", "desktop", ["idle", "click_only", "click_only_offcenter", "click_delay", "move1_click", "steps5", "steps10", "steps25", "steps60_center", "human", "human_slow", "human_idle", "wander", "type_fast", "type_mid", "type_human", "type_shift", "type_then_click", "key_activate", "key_space", "scroll_wheel", "scroll_script", "untrusted_click", "untrusted_input", "hover_then_click", "dblclick", "right_click"]],
  ["chromium", "touch", ["tap", "tap_center", "click_only", "steps10"]],
  ["firefox", "desktop", ["idle", "click_only", "click_delay", "move1_click", "steps10", "steps25", "human", "human_slow", "type_mid", "type_human", "type_shift", "key_activate", "scroll_wheel", "untrusted_click", "hover_then_click", "wander"]],
  ["firefox", "touch", ["tap", "click_only"]],
];

const out = [];
for (const [engine, mode, scenarios] of PLAN) {
  const browser = await ENGINES[engine].launch({ headless: true });
  const version = browser.version();
  for (const name of scenarios) {
    const ctx = await browser.newContext({
      viewport: { width: 1000, height: 700 },
      ...(mode === "touch" && { hasTouch: true }),
    });
    const page = await ctx.newPage();
    const rec = { engine, version, mode, scenario: name };
    try {
      await page.goto(url);
      await setup(page, await mintBlob());
      await sleep(page, 150);
      await SCENARIOS[name](page);
      const res = await finalize(page);
      if (res.d) {
        const data = JSON.parse(res.d);
        rec.trace = data.bh ?? null;
        rec.ag = data.ag ?? [];
      } else rec.error = JSON.stringify(res).slice(0, 100);
    } catch (e) {
      rec.error = String(e).split("\n")[0].slice(0, 160);
    }
    console.error(engine, mode, name, rec.error ?? `moves=${rec.trace?.m?.length} keys=${rec.trace?.k?.length} act=${rec.trace?.a ? rec.trace.a.k : "-"}`);
    out.push(rec);
    await ctx.close();
  }
  await browser.close();
}
server.close();
writeFileSync(process.argv[2], JSON.stringify(out));
console.error(`wrote ${out.length} records (${out.filter((o) => o.trace).length} with trace)`);
