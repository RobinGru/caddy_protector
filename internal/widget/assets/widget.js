// Bootstrap (loaded as <script type="module">): reads the config, checks
// browser support and wires api + protocol handlers + flow + ui together.
import { createApi } from "./api.js";
import { run } from "./flow.js";
import { createLoopGuard } from "./loopguard.js";
import { protocols } from "./protocols.js";
import { createUI, getTexts } from "./ui.js";

function readConfig() {
  const el = document.getElementById("caddy-protector-config");
  if (!el) throw new Error("config missing");
  const cfg = JSON.parse(el.textContent);
  if (typeof cfg.endpoint !== "string" || !cfg.endpoint.startsWith("/") ||
      typeof cfg.state !== "string" || typeof cfg.wasmURL !== "string") {
    throw new Error("config invalid");
  }
  return cfg;
}

function start() {
  const ui = createUI(document);
  const texts = getTexts(document.documentElement.dataset.cpLanguage);
  let config;
  try {
    config = readConfig();
  } catch (err) {
    console.error(err);
    return ui.fail(texts.badConfig, false);
  }
  if (typeof WebAssembly !== "object" || typeof Worker !== "function" ||
      typeof DecompressionStream !== "function") {
    return ui.fail(texts.unsupported, false);
  }

  if (navigator.cookieEnabled === false) return ui.fail(texts.noCookies, false);

  let storage = null;
  try { storage = window.sessionStorage; } catch { /* guard disabled */ }
  const guard = createLoopGuard(storage);
  const here = location.pathname + location.search;

  const deps = {
    api: createApi(config.endpoint),
    handlers: protocols,
    env: {
      config,
      // Optional "workerURL" lets the server add a ?v= cache-busting query.
      workerURL: config.workerURL || `${config.endpoint}worker.js`,
      concurrency: navigator.hardwareConcurrency || 2,
    },
    state: config.state,
    ui,
    texts,
  };
  const go = async () => {
    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    const result = await run(deps, sleep, (err) => console.warn("challenge attempt failed:", err));
    if (result.outcome === "success") {
      guard.recordSuccess(result.returnTo, here);
      location.replace(result.returnTo);
    }
    else if (result.outcome === "reload") location.reload();
    else if (result.outcome === "denied") ui.fail(texts.denied, false);
    else ui.fail(texts.failed, true);
  };
  ui.onRetryClick(() => {
    guard.reset();
    go();
  });
  if (guard.tripped(here)) ui.fail(texts.failed, true);
  else go();
}

start();
