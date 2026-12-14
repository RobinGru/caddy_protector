// Orchestration: one attempt = fetch challenge -> solve every sub-challenge
// through its protocol handler (in parallel) -> redeem. run() wraps attempts
// with the retry policy. No DOM, no globals: everything is injected.
import { ChallengeError, decideRetry } from "./retry.js";

const FIRST_FETCH_MS = 30000;
const MIN_ATTEMPT_MS = 10000;
const MAX_ATTEMPT_MS = 10 * 60 * 1000;
const EXPIRY_MARGIN_MS = 5000;

// ui: {status(text), progress(fraction), reset()}; texts: German strings.
// ctl: {tries, sleep} shared with run(); a rate-limited redeem (429) is retried
// with the same token and solutions and counts towards the retry budget.
export async function attempt(deps, ctl) {
  const clock = deps.clock || {
    now: () => Date.now(),
    setTimeout: (fn, ms) => setTimeout(fn, ms),
    clearTimeout: (h) => clearTimeout(h),
  };
  const controller = new AbortController();
  let timer = null;
  let expire;
  const expired = new Promise((_, reject) => { expire = reject; });
  expired.catch(() => {}); // only observed through the race below
  // (Re-)arms the attempt deadline; on expiry fetches are aborted and the
  // race rejects with a retryable error (the caller's finally disposes workers).
  const arm = (ms) => {
    clock.clearTimeout(timer);
    timer = clock.setTimeout(() => {
      controller.abort();
      expire(new ChallengeError("retryable", "attempt deadline"));
    }, ms);
  };
  arm(FIRST_FETCH_MS);
  try {
    return await Promise.race([attemptBody(deps, ctl, controller.signal, arm, clock), expired]);
  } finally {
    clock.clearTimeout(timer);
    controller.abort();
  }
}

// Time budget of an attempt: until the challenge expires (server clock, ms)
// minus a margin; bounded so clock skew can neither starve nor stall it.
export function attemptBudgetMs(expires, now) {
  if (!Number.isFinite(expires)) return MAX_ATTEMPT_MS;
  return Math.min(MAX_ATTEMPT_MS, Math.max(MIN_ATTEMPT_MS, expires - now - EXPIRY_MARGIN_MS));
}

async function attemptBody({ api, handlers, env: baseEnv, state, ui, texts }, ctl, signal, arm, clock) {
  const env = { ...baseEnv, signal };
  ui.status(texts.solving);
  const challenge = await api.challenge(signal);
  arm(attemptBudgetMs(challenge.expires, clock.now()));

  // Group sub-challenges by protocol; unknown protocols cannot be solved.
  const groups = new Map();
  challenge.challenges.forEach((ch, index) => {
    const handler = handlers[ch && ch.protocol];
    if (!handler) throw new ChallengeError("fatal", `unsupported protocol ${ch && ch.protocol}`);
    if (!groups.has(handler)) groups.set(handler, []);
    groups.get(handler).push({ ...ch, index });
  });

  const fractions = new Array(challenge.challenges.length).fill(0);
  const report = () =>
    ui.progress(Math.min(0.99, fractions.reduce((a, b) => a + b, 0) / fractions.length));
  const solutions = new Array(challenge.challenges.length);
  const contexts = [];

  try {
    // Handlers with `after` are prepared at once but solved only when all other
    // groups are done (their work, e.g. a behavior trace, should span that time).
    const solveItems = (handler, items, ctx) =>
      Promise.all(items.map(async (item) => {
        solutions[item.index] = await handler.solve(item.payload, ctx, (f) => {
          fractions[item.index] = f;
          report();
        });
        fractions[item.index] = 1;
        report();
      }));
    const prepared = [...groups].map(async ([handler, items]) => {
      const ctx = await handler.prepare(items, env);
      if (signal.aborted) handler.dispose(ctx); // prepared after the deadline: nobody else will
      else contexts.push([handler, ctx]);
      return [handler, items, ctx];
    });
    // Aborted (deadline) -> leave the solve phase so the finally block disposes workers/iframe.
    const aborted = new Promise((_, reject) => {
      signal.addEventListener("abort", () => reject(new ChallengeError("retryable", "attempt deadline")));
    });
    aborted.catch(() => {});
    const solveAll = async () => {
      await Promise.all(prepared.map(async (p) => {
        const [handler, items, ctx] = await p;
        if (!handler.after) await solveItems(handler, items, ctx);
      }));
      await Promise.all(prepared.map(async (p) => {
        const [handler, items, ctx] = await p;
        if (handler.after) await solveItems(handler, items, ctx);
      }));
    };
    await Promise.race([solveAll(), aborted]);
  } finally {
    contexts.forEach(([handler, ctx]) => handler.dispose(ctx));
  }

  ui.progress(1);
  ui.status(texts.redeeming);
  for (;;) {
    try {
      return await api.redeem(challenge.token, solutions, state, signal);
    } catch (err) {
      const d = err && err.status === 429 ? decideRetry(err, ctl.tries) : null;
      if (!d || d.action !== "retry") throw err;
      ctl.tries++;
      ui.status(texts.waiting);
      await ctl.sleep(d.delayMs);
      ui.status(texts.redeeming);
    }
  }
}

// Resolves to {outcome: "success", returnTo} | "denied" | "reload" | "failed".
export async function run(deps, sleep, log = () => {}) {
  const ctl = { tries: 0, sleep };
  for (;;) {
    deps.ui.reset();
    try {
      return { outcome: "success", returnTo: await attempt(deps, ctl) };
    } catch (err) {
      log(err);
      const d = decideRetry(err, ctl.tries++);
      if (d.action === "denied" || d.action === "reload") return { outcome: d.action };
      if (d.action === "fail") return { outcome: "failed" };
      deps.ui.status(d.rateLimited ? deps.texts.waiting : deps.texts.retrying);
      await sleep(d.delayMs);
    }
  }
}
