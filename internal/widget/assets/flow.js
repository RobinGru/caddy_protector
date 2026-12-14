// Orchestration: one attempt = fetch challenge -> solve every sub-challenge
// through its protocol handler (in parallel) -> redeem. run() wraps attempts
// with the retry policy. No DOM, no globals: everything is injected.
import { ChallengeError, decideRetry } from "./retry.js";

// ui: {status(text), progress(fraction), reset()}; texts: German strings.
export async function attempt({ api, handlers, env, state, ui, texts }) {
  ui.status(texts.solving);
  const challenge = await api.challenge();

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
    await Promise.all([...groups].map(async ([handler, items]) => {
      const ctx = await handler.prepare(items, env);
      contexts.push([handler, ctx]);
      await Promise.all(items.map(async (item) => {
        solutions[item.index] = await handler.solve(item.payload, ctx, (f) => {
          fractions[item.index] = f;
          report();
        });
        fractions[item.index] = 1;
        report();
      }));
    }));
  } finally {
    contexts.forEach(([handler, ctx]) => handler.dispose(ctx));
  }

  ui.progress(1);
  ui.status(texts.redeeming);
  return api.redeem(challenge.token, solutions, state);
}

// Resolves to {outcome: "success", returnTo} | "denied" | "reload" | "failed".
export async function run(deps, sleep, log = () => {}) {
  for (let tries = 0; ; tries++) {
    deps.ui.reset();
    try {
      return { outcome: "success", returnTo: await attempt(deps) };
    } catch (err) {
      log(err);
      const d = decideRetry(err, tries);
      if (d.action === "denied" || d.action === "reload") return { outcome: d.action };
      if (d.action === "fail") return { outcome: "failed" };
      deps.ui.status(d.rateLimited ? deps.texts.waiting : deps.texts.retrying);
      await sleep(d.delayMs);
    }
  }
}
