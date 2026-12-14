// Protocol handler for "instrumentation" (Cap instrumentation, capjs-core 0.1.25).
// The server sends a generated script (base64 of deflate-raw JavaScript). It runs
// in a hidden same-origin srcdoc iframe and reports a result via postMessage,
// which is sent back unchanged as {instr}. Handler interface: see protocol-hashwx.js.
import { ChallengeError } from "./retry.js";

const MAX_SCRIPT_BYTES = 1024 * 1024;
const TIMEOUT_MS = 20000;
const CSP_BLOCKED_MS = 250;
const KNOWN_ERRORS = ["csp_blocked", "natives_tampered", "env_failed", "script_failed"];

async function inflate(format, bytes, tolerateTrailer) {
  const ds = new DecompressionStream(format);
  const writer = ds.writable.getWriter();
  writer.write(bytes).then(() => writer.close()).catch(() => {});
  const reader = ds.readable.getReader();
  const chunks = [];
  let len = 0;
  for (;;) {
    let step;
    try {
      step = await reader.read();
    } catch (err) {
      if (tolerateTrailer && len) break;
      throw err;
    }
    if (step.done) break;
    len += step.value.length;
    if (len > MAX_SCRIPT_BYTES) {
      reader.cancel().catch(() => {});
      throw new Error("instrumentation script too large");
    }
    chunks.push(step.value);
  }
  const out = new Uint8Array(len);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

async function decodeScript(blob) {
  const bin = atob(blob);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  let raw;
  try {
    raw = await inflate("deflate-raw", bytes, false);
  } catch (err) {
    if (/too large/.test(err.message)) throw err;
    // Upstream fallback: zlib stream with a synthetic header, trailer optional.
    const wrapped = new Uint8Array(bytes.length + 2);
    wrapped.set([0x78, 0x01]);
    wrapped.set(bytes, 2);
    raw = await inflate("deflate", wrapped, true);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(raw);
}

// Keeps the script from ending its element or opening an HTML comment.
function escapeScript(text) {
  return text.replace(/<\/(script)/gi, "<\\/$1").replace(/<!--/g, "<\\!--");
}

function buildSrcdoc(script, nonce) {
  const attr = nonce ? ` nonce="${nonce.replace(/&/g, "&amp;").replace(/"/g, "&quot;")}"` : "";
  return `<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body><script${attr}>${escapeScript(script)}\n</script></body></html>`;
}

// Starts the iframe at once; session.result resolves (never rejects) to
// {__error}, {__timeout}, {__blocked} or the script's {i,state,d}.
function startSession(blob, doc, win) {
  let finished = false;
  let iframe = null;
  let readyNonce = null;
  let timer = null;
  let wantFinal = false;
  let settle;
  const result = new Promise((resolve) => { settle = resolve; });

  const finish = (value) => {
    if (finished) return;
    finished = true;
    clearTimeout(timer);
    win.removeEventListener("message", onMessage);
    iframe?.remove();
    settle(value);
  };
  const sendFinalize = () =>
    iframe?.contentWindow?.postMessage({ type: "cap:finalize", nonce: readyNonce }, win.location.origin);

  function onMessage(ev) {
    if (finished || !iframe?.contentWindow || ev.source !== iframe.contentWindow) return;
    if (ev.origin !== win.location.origin) return;
    const d = ev.data;
    if (!d || typeof d !== "object") return;
    if (d.type === "cap:ready") {
      if (readyNonce !== null || typeof d.nonce !== "string") return;
      readyNonce = d.nonce;
      if (wantFinal) sendFinalize();
      return;
    }
    if (typeof d.nonce !== "string") return;
    // A result needs the handshake; cap:error may precede it (natives_tampered
    // is posted before cap:ready). Once ready was seen, the nonce must match.
    if (readyNonce !== null && d.nonce !== readyNonce) return;
    if (d.type === "cap:instr") {
      if (readyNonce === null) return;
      if (d.early === true) return;
      if (d.blocked === true) finish({ __blocked: true });
      else if (d.result && typeof d.result === "object") finish(d.result);
      else finish({ __timeout: true });
    } else if (d.type === "cap:error") {
      finish({ __error: KNOWN_ERRORS.includes(d.reason) ? d.reason : "script_failed" });
    }
  }
  win.addEventListener("message", onMessage);

  (async () => {
    const script = await decodeScript(blob);
    if (finished) return;
    const nonce = doc.querySelector("script[nonce]")?.nonce || "";
    iframe = doc.createElement("iframe");
    iframe.setAttribute("sandbox", "allow-scripts allow-same-origin");
    iframe.setAttribute("aria-hidden", "true");
    iframe.setAttribute("tabindex", "-1");
    iframe.className = "cp-instr-frame";
    iframe.srcdoc = buildSrcdoc(script, nonce);
    iframe.addEventListener("load", () => {
      let ran = true;
      try {
        // The script sets window.onload; still null means it never ran.
        ran = !iframe.contentDocument?.querySelector("script") || iframe.contentWindow.onload !== null;
      } catch { /* cross-origin access: cannot tell, assume it ran */ }
      if (ran) return;
      setTimeout(() => {
        if (readyNonce === null) finish({ __error: "csp_blocked" });
      }, CSP_BLOCKED_MS);
    });
    doc.documentElement.appendChild(iframe);
  })().catch(() => finish({ __timeout: true }));

  return {
    result,
    // Sends finalize (as soon as the script is ready) and arms the timeout.
    finalize() {
      if (finished) return;
      wantFinal = true;
      timer ??= setTimeout(() => finish({ __timeout: true }), TIMEOUT_MS);
      if (readyNonce !== null) sendFinalize();
    },
    stop: () => finish({ __timeout: true }),
  };
}

export const instrumentation = {
  name: "instrumentation",
  // Solved only after all other protocols: finalize ends the behavior trace.
  after: true,

  // env: {document?, window?} (defaults to the globals; injectable for tests)
  async prepare(challenges, env = {}) {
    const p = challenges.length === 1 ? challenges[0].payload : null;
    if (!p || typeof p.blob !== "string" || p.blob === "") {
      throw new ChallengeError("fatal", "malformed instrumentation challenge");
    }
    return { session: startSession(p.blob, env.document || document, env.window || window) };
  },

  async solve(_payload, ctx) {
    ctx.session.finalize();
    const out = await ctx.session.result;
    if (out.__error) return { error: out.__error };
    if (out.__timeout) return { timeout: true };
    if (out.__blocked) return { blocked: true };
    return { instr: out };
  },

  dispose(ctx) {
    ctx?.session.stop();
  },
};
