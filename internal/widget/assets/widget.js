// Bootstrap (loaded as <script type="module">): reads the config, checks
// browser support and wires api + protocol handlers + flow + ui together.
import { createApi } from "./api.js";
import { run } from "./flow.js";
import { protocols } from "./protocols.js";
import { TEXTS, createUI } from "./ui.js";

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
  let config;
  try {
    config = readConfig();
  } catch (err) {
    console.error(err);
    return ui.fail(TEXTS.badConfig, false);
  }
  if (typeof WebAssembly !== "object" || typeof Worker !== "function") {
    return ui.fail(TEXTS.unsupported, false);
  }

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
    texts: TEXTS,
  };
  const go = async () => {
    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    const result = await run(deps, sleep, (err) => console.warn("challenge attempt failed:", err));
    if (result.outcome === "success") location.replace(result.returnTo);
    else if (result.outcome === "reload") location.reload();
    else if (result.outcome === "denied") ui.fail(TEXTS.denied, false);
    else ui.fail(TEXTS.failed, true);
  };
  ui.onRetryClick(go);
  go();
}

start();
