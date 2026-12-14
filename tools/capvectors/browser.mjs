// Runs a Cap instrumentation blob in a real browser the way the upstream widget
// does (cap-widget 0.1.66, startInstrumentation in src/cap.js): same sandboxed
// srcdoc iframe, same ready/finalize/instr handshake, same error mapping, same
// solution forms. Used by check-go-instr.mjs and gen-instr-browser.mjs.
//
// Browsers come from ~/.cache/ms-playwright (playwright-core, pinned; no
// download). Dev tooling only.
import http from "node:http";
import { chromium, firefox } from "playwright-core";

const ENGINES = { chromium, firefox };

// Faithful copy of the widget logic. Runs inside the page; `blob` is the
// base64 payload. Returns {__blocked|__error|__timeout} or {i,state,d}.
async function widgetSolve({ blob, isolated, trigger }) {
  const INSTR_ERRORS = ["csp_blocked", "natives_tampered", "env_failed", "script_failed"];

  async function decompress(format, bytes, trailerless) {
    const ds = new DecompressionStream(format);
    const writer = ds.writable.getWriter();
    const reader = ds.readable.getReader();
    writer.write(bytes).then(() => writer.close()).catch(() => {});
    const chunks = [];
    let len = 0;
    while (true) {
      let step;
      try {
        step = await reader.read();
      } catch (e) {
        if (trailerless && len) break;
        throw e;
      }
      if (step.done) break;
      chunks.push(step.value);
      len += step.value.length;
    }
    const out = new Uint8Array(len);
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.length;
    }
    return out;
  }
  async function inflateRaw(compressed) {
    try {
      return await decompress("deflate-raw", compressed, false);
    } catch {}
    const wrapped = new Uint8Array(compressed.length + 2);
    wrapped[0] = 0x78;
    wrapped[1] = 0x01;
    wrapped.set(compressed, 2);
    return await decompress("deflate", wrapped, true);
  }

  function startInstrumentation(instrBytes, host) {
    let finished = false;
    let ready = false;
    let wantFinal = false;
    let nonce = null;
    let timer = null;
    let iframe = null;
    let settle;
    let markReady;
    const out = new Promise((resolve) => { settle = resolve; });
    const session = { observing: false, result: null, ready: new Promise((resolve) => { markReady = resolve; }) };
    const send = () => iframe?.contentWindow?.postMessage({ type: "cap:finalize", nonce }, "*");
    const finish = (value) => {
      if (finished) return;
      finished = true;
      session.result = value;
      clearTimeout(timer);
      window.removeEventListener("message", onMessage);
      iframe?.remove();
      markReady();
      settle(value);
    };
    const onMessage = (ev) => {
      if (!iframe?.contentWindow || ev.source !== iframe.contentWindow) return;
      const d = ev.data;
      if (!d || typeof d !== "object") return;
      if (d.type === "cap:ready") {
        ready = true;
        nonce = d.nonce;
        session.observing = d.observe === true;
        markReady();
        if (wantFinal) send();
      } else if (d.type === "cap:instr") {
        if (d.early === true) return;
        finish(d.blocked ? { __blocked: true, blockReason: d.blockReason || "automated_browser" } : d.result || { __timeout: true });
      } else if (d.type === "cap:error") {
        finish({ __error: INSTR_ERRORS.includes(d.reason) ? d.reason : "script_failed" });
      }
    };
    session.finalize = () => {
      if (!finished) {
        wantFinal = true;
        timer ??= setTimeout(() => finish({ __timeout: true }), 20000);
        if (ready) send();
      }
      return out;
    };
    session.stop = () => finish({ __timeout: true });
    window.addEventListener("message", onMessage);

    (async () => {
      const bin = atob(instrBytes);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const scriptText = new TextDecoder().decode(await inflateRaw(bytes));
      if (finished) return;
      iframe = document.createElement("iframe");
      iframe.setAttribute("sandbox", isolated ? "allow-scripts" : "allow-scripts allow-same-origin");
      iframe.setAttribute("aria-hidden", "true");
      iframe.setAttribute("tabindex", "-1");
      iframe.style.cssText = "position:absolute;width:1px;height:1px;top:-9999px;left:-9999px;border:none;opacity:0;pointer-events:none;";
      iframe.srcdoc = `<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body><script>${scriptText}\n</scr${"ipt"}></body></html>`;
      iframe.addEventListener("load", () => {
        if (isolated) {
          setTimeout(() => { if (!ready && !finished) finish({ __error: "csp_blocked" }); }, 1000);
          return;
        }
        let ran = true;
        try {
          const doc = iframe.contentDocument;
          ran = !doc?.querySelector("script") || iframe.contentWindow.onload !== null;
        } catch {}
        if (ran) return;
        setTimeout(() => { if (!ready && !finished) finish({ __error: "csp_blocked" }); }, 250);
      });
      (host.host?.getClientRects().length === 0 ? document.documentElement : host).appendChild(iframe);
    })().catch(() => finish({ __timeout: true }));

    return session;
  }

  // The widget element hosts a shadow root; the iframe goes into it.
  const widget = document.createElement("div");
  document.body.appendChild(widget);
  const shadow = widget.attachShadow({ mode: "open" });
  if (trigger) {
    // Activation surface of the upstream widget (.captcha-trigger inside the
    // shadow root the iframe lives in); the trace attaches its listeners here.
    const el = document.createElement("div");
    el.className = "captcha-trigger";
    el.tabIndex = 0;
    el.style.cssText = "position:fixed;left:120px;top:90px;width:240px;height:64px;background:#ddd";
    shadow.appendChild(el);
  }
  const session = startInstrumentation(blob, shadow);
  window.__cap = session;
  await session.ready;
  return true;
}

// Sends the finalize message (after the scripted interaction) and waits for
// the result, like the widget does once the user activated the trigger.
async function widgetFinalize() {
  return await window.__cap.finalize();
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Deterministic PRNG for the scripted paths (fixtures stay explainable).
function prng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// Quadratic Bezier with perpendicular wobble and uneven timing.
async function curvedMove(page, from, to, rnd) {
  const n = 28 + Math.floor(rnd() * 12);
  const bend = (rnd() - 0.5) * 160;
  const mx = (from.x + to.x) / 2 + bend;
  const my = (from.y + to.y) / 2 - bend / 2;
  for (let i = 1; i <= n; i++) {
    const t = i / n;
    const e = t * t * (3 - 2 * t);
    const x = (1 - e) ** 2 * from.x + 2 * (1 - e) * e * mx + e * e * to.x + (rnd() - 0.5) * 1.6;
    const y = (1 - e) ** 2 * from.y + 2 * (1 - e) * e * my + e * e * to.y + (rnd() - 0.5) * 1.6;
    await page.mouse.move(x, y);
    await sleep(6 + rnd() * 14);
  }
}

async function drive(page, scenario) {
  const rnd = prng(20260101);
  const target = { x: 120 + 70 + (rnd() - 0.5) * 60, y: 90 + 32 + (rnd() - 0.5) * 30 };
  if (scenario === "moves") {
    await curvedMove(page, { x: 20, y: 30 }, { x: 420, y: 300 }, rnd);
    await curvedMove(page, { x: 420, y: 300 }, { x: 60, y: 220 }, rnd);
  } else if (scenario === "human") {
    await page.mouse.move(20, 30);
    await curvedMove(page, { x: 20, y: 30 }, target, rnd);
    await sleep(90 + rnd() * 80);
    await page.mouse.down();
    await sleep(70 + rnd() * 60);
    await page.mouse.up();
  } else if (scenario === "direct") {
    await page.mouse.click(target.x, target.y);
  } else if (scenario === "key") {
    await page.evaluate(() => document.querySelector("div").shadowRoot.querySelector(".captcha-trigger").focus());
    await sleep(40);
    await page.keyboard.press("Enter");
  }
  await sleep(30);
}

// Maps the widget result to the solution entry (cap.js, format 2).
export function toSolution(out) {
  if (out.__error) return { error: out.__error };
  if (out.__timeout) return { timeout: true };
  if (out.__blocked) return { blocked: true };
  return { instr: out };
}

// Opens a browser once and solves blobs. headless: false needs a display.
//
// stealth (chromium only): drops --enable-automation, sets
// --disable-blink-features=AutomationControlled and a regular Chrome user
// agent, so the browser does not announce itself through the cheap
// automation signals. This exists to exercise the positive path of
// blockAutomatedBrowsers; it is not a bypass of anything we ship.
export async function openBrowser(engine, { headless = true, executablePath, stealth = false } = {}) {
  const server = http.createServer((_req, res) => {
    res.setHeader("content-type", "text/html; charset=utf-8");
    res.end("<!doctype html><html><head><meta charset=utf-8><title>cap</title></head><body></body></html>");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${server.address().port}/`;
  const browser = await ENGINES[engine].launch({
    headless,
    executablePath,
    ...(stealth && { ignoreDefaultArgs: ["--enable-automation"], args: ["--disable-blink-features=AutomationControlled"] }),
  });
  const version = browser.version();
  const userAgent = stealth
    ? `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${version.split(".")[0]}.0.0.0 Safari/537.36`
    : undefined;
  return {
    engine,
    version,
    headless,
    // Returns {out, solution, ms, logs}. A fresh context/page per blob.
    //
    // scenario scripts real pointer/keyboard input before finalize (the
    // trace collector sees trusted events from the browser):
    //   idle    no input, no trigger (invisible auto-start)
    //   moves   wandering pointer, no trigger
    //   human   curved path with jitter to the trigger, press and release
    //   direct  page.click on the trigger (no approach path)
    //   key     focus the trigger and press Enter
    async solve(blob, { isolated = false, scenario = "idle" } = {}) {
      const ctx = await browser.newContext({ userAgent });
      const page = await ctx.newPage();
      const logs = [];
      page.on("console", (m) => logs.push(`${m.type()}: ${m.text()}`.slice(0, 200)));
      page.on("pageerror", (e) => logs.push(`pageerror: ${String(e).slice(0, 200)}`));
      try {
        await page.goto(url);
        const t = Date.now();
        await page.evaluate(widgetSolve, { blob, isolated, trigger: scenario !== "idle" && scenario !== "moves" });
        await drive(page, scenario);
        const out = await page.evaluate(widgetFinalize);
        return { out, solution: toSolution(out), ms: Date.now() - t, logs };
      } finally {
        await ctx.close();
      }
    },
    async close() {
      await browser.close();
      server.close();
    },
  };
}
