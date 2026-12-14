// Records real instrumentation results (level 2, original generator) from Playwright browsers
// (Chromium, Firefox; dev tooling only, nothing is added to package.json).
// usage: PLAYWRIGHT_DIR=/dir/with/node_modules PW_CHROMIUM_SHELL=... PW_CHROMIUM=... PW_FIREFOX=... node record-instr.mjs out.json
// The output is consumed by gen-detect.mjs / gen-verify.mjs via --record.
import { createRequire } from "node:module";
import { writeFileSync } from "node:fs";
import { inflateRawSync } from "node:zlib";
const req = createRequire(process.env.PLAYWRIGHT_DIR + "/package.json");
const pw = req("playwright");
import { instr } from "./instr-lib.mjs";
const { generateInstrumentation } = instr;

const configs = [
  { name: "chromium-shell", type: "chromium", opts: { executablePath: process.env.PW_CHROMIUM_SHELL } },
  { name: "chromium-new-headless", type: "chromium", opts: { executablePath: process.env.PW_CHROMIUM } },
  { name: "chromium-mobile", type: "chromium", opts: { executablePath: process.env.PW_CHROMIUM_SHELL }, ctx: { ...pw.devices["Pixel 7"] } },
  { name: "chromium-1080", type: "chromium", opts: { executablePath: process.env.PW_CHROMIUM_SHELL }, ctx: { viewport: { width: 1920, height: 1080 }, locale: "de-DE", timezoneId: "Europe/Berlin" } },
  { name: "firefox", type: "firefox", opts: { executablePath: process.env.PW_FIREFOX } },
  { name: "firefox-1080", type: "firefox", opts: { executablePath: process.env.PW_FIREFOX }, ctx: { viewport: { width: 1920, height: 1080 }, locale: "fr-FR" } },
];


const results = [];
for (const c of configs) {
  for (const iso of [false]) {
    let browser;
    try {
      browser = await pw[c.type].launch(c.opts);
    } catch (e) {
      console.error("skip", c.name, String(e).split("\n")[0]);
      continue;
    }
    try {
      const ctx = await browser.newContext(c.ctx || {});
      const page = await ctx.newPage();
      await page.goto("about:blank");
      for (const block of [false, true]) {
        const instr = await generateInstrumentation({ obfuscationLevel: 2, blockAutomatedBrowsers: block, ttlMs: 600000 });
        const script = inflateRawSync(Buffer.from(instr.instrumentation, "base64")).toString("utf8");
        const out = await page.evaluate(
          ({ script, id }) =>
            new Promise((resolve) => {
              const iframe = document.createElement("iframe");
              iframe.setAttribute("sandbox", "allow-scripts allow-same-origin");
              const to = setTimeout(() => resolve({ timeout: true }), 25000);
              window.addEventListener("message", (ev) => {
                const d = ev.data;
                if (!d || typeof d !== "object" || ev.source !== iframe.contentWindow) return;
                if (d.type === "cap:ready") iframe.contentWindow.postMessage({ type: "cap:finalize", nonce: d.nonce }, "*");
                else if (d.type === "cap:instr") { clearTimeout(to); resolve(d.blocked ? { blocked: true } : { result: d.result }); }
                else if (d.type === "cap:error") { clearTimeout(to); resolve({ error: d.reason }); }
              });
              iframe.srcdoc = `<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body><script>${script}\n</scr` + `ipt></body></html>`;
              document.body.appendChild(iframe);
            }),
          { script, id: instr.id },
        );
        const meta = {
          id: instr.id, iat: instr.iat, vars: instr.vars, binding: instr.binding,
          blockAutomatedBrowsers: instr.blockAutomatedBrowsers === true, blockAutomatedInteractions: false,
          detectAutomatedInteractions: false, behavior: false, behaviorEnforced: false, expires: instr.iat + 600000,
        };
        console.error(c.name, block, Object.keys(out), out.result ? out.result.d.length : "");
        results.push({ browser: c.name, block, meta, now: Date.now(), out });
      }
    } finally {
      await browser.close();
    }
  }
}
writeFileSync(process.argv[2], JSON.stringify(results));
