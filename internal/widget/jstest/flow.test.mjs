// Flow tests with fake api, handlers and ui (no DOM, no workers).
import assert from "node:assert/strict";
import { test } from "node:test";
import { run } from "../assets/flow.js";
import { ChallengeError, errorForStatus } from "../assets/retry.js";

const texts = { solving: "solving", redeeming: "redeeming", retrying: "retrying", waiting: "waiting" };

const makeUI = () => {
  const log = [];
  return { log, status: (t) => log.push(`status:${t}`), progress: () => {}, reset: () => log.push("reset") };
};
const fakeHandler = (name, disposed) => ({
  name,
  async prepare() { return { name }; },
  async solve(payload) { return { nonce: `${name}-${payload.v}` }; },
  dispose(ctx) { disposed.push(ctx.name); },
});
const challenge = (...protocols) => ({
  token: "tok",
  challenges: protocols.map((protocol, i) => ({ protocol, payload: { v: i } })),
});
const noSleep = async () => {};

test("dispatches by protocol, keeps solution order, disposes handlers", async () => {
  const disposed = [];
  let redeemed;
  const deps = {
    api: { challenge: async () => challenge("a", "b", "a"), redeem: async (t, s, st) => { redeemed = { t, s, st }; return "/ok"; } },
    handlers: { a: fakeHandler("a", disposed), b: fakeHandler("b", disposed) },
    env: {}, state: "S", ui: makeUI(), texts,
  };
  assert.deepEqual(await run(deps, noSleep), { outcome: "success", returnTo: "/ok" });
  assert.deepEqual(redeemed.s, [{ nonce: "a-0" }, { nonce: "b-1" }, { nonce: "a-2" }]);
  assert.equal(redeemed.st, "S");
  assert.deepEqual(disposed.sort(), ["a", "b"]);
});

test("technical failures retry twice with fresh challenges, then fail", async () => {
  let calls = 0;
  const sleeps = [];
  const deps = {
    api: { challenge: async () => { calls++; throw new ChallengeError("retryable", "x"); } },
    handlers: {}, env: {}, state: "S", ui: makeUI(), texts,
  };
  assert.deepEqual(await run(deps, async (ms) => sleeps.push(ms)), { outcome: "failed" });
  assert.equal(calls, 3);
  assert.deepEqual(sleeps, [1000, 1000]);
});

test("403 on redeem stops immediately", async () => {
  let calls = 0;
  const deps = {
    api: { challenge: async () => { calls++; return challenge("a"); }, redeem: async () => { throw new ChallengeError("denied", "403"); } },
    handlers: { a: fakeHandler("a", []) }, env: {}, state: "S", ui: makeUI(), texts,
  };
  assert.deepEqual(await run(deps, noSleep), { outcome: "denied" });
  assert.equal(calls, 1);
});

test("unknown protocol is fatal (no retry)", async () => {
  let calls = 0;
  const deps = {
    api: { challenge: async () => { calls++; return challenge("instrumentation"); } },
    handlers: {}, env: {}, state: "S", ui: makeUI(), texts,
  };
  assert.deepEqual(await run(deps, noSleep), { outcome: "failed" });
  assert.equal(calls, 1);
});

test("recovers after one technical failure", async () => {
  let calls = 0;
  const deps = {
    api: {
      challenge: async () => { if (calls++ === 0) throw new ChallengeError("retryable", "x"); return challenge("a"); },
      redeem: async () => "/",
    },
    handlers: { a: fakeHandler("a", []) }, env: {}, state: "S", ui: makeUI(), texts,
  };
  assert.equal((await run(deps, noSleep)).outcome, "success");
});

test("state_expired surfaces as reload outcome without retry", async () => {
  let calls = 0;
  const deps = {
    api: { challenge: async () => { calls++; return challenge("a"); }, redeem: async () => { throw new ChallengeError("reload", "state expired"); } },
    handlers: { a: fakeHandler("a", []) }, env: {}, state: "S", ui: makeUI(), texts,
  };
  assert.deepEqual(await run(deps, noSleep), { outcome: "reload" });
  assert.equal(calls, 1);
});

test("429 on redeem retries redeem with same token and solutions, no new challenge", async () => {
  let challenges = 0;
  const redeems = [];
  const sleeps = [];
  const deps = {
    api: {
      challenge: async () => { challenges++; return challenge("a"); },
      redeem: async (t, s) => {
        redeems.push({ t, s });
        if (redeems.length === 1) throw errorForStatus(429, "3");
        return "/ok";
      },
    },
    handlers: { a: fakeHandler("a", []) }, env: {}, state: "S", ui: makeUI(), texts,
  };
  assert.deepEqual(await run(deps, async (ms) => sleeps.push(ms)), { outcome: "success", returnTo: "/ok" });
  assert.equal(challenges, 1);
  assert.equal(redeems.length, 2);
  assert.deepEqual(redeems[1], redeems[0]);
  assert.deepEqual(sleeps, [3000]);
});

test("429 on redeem counts towards the retry budget, then fails", async () => {
  let challenges = 0;
  let redeems = 0;
  const deps = {
    api: {
      challenge: async () => { challenges++; return challenge("a"); },
      redeem: async () => { redeems++; throw errorForStatus(429, "1"); },
    },
    handlers: { a: fakeHandler("a", []) }, env: {}, state: "S", ui: makeUI(), texts,
  };
  assert.deepEqual(await run(deps, noSleep), { outcome: "failed" });
  assert.equal(challenges, 1);
  assert.equal(redeems, 3);
});

test("503 on redeem is retried with a fresh challenge", async () => {
  let challenges = 0;
  let redeems = 0;
  const deps = {
    api: {
      challenge: async () => { challenges++; return challenge("a"); },
      redeem: async () => { if (redeems++ === 0) throw errorForStatus(503, "1"); return "/"; },
    },
    handlers: { a: fakeHandler("a", []) }, env: {}, state: "S", ui: makeUI(), texts,
  };
  assert.equal((await run(deps, noSleep)).outcome, "success");
  assert.equal(challenges, 2);
});

test("`after` handlers are prepared at once but solved only after all other groups", async () => {
  const order = [];
  let releaseA;
  const gate = new Promise((r) => { releaseA = r; });
  const handlers = {
    a: { name: "a", async prepare() { order.push("prep-a"); return {}; },
      async solve() { order.push("solve-a-start"); await gate; order.push("solve-a-end"); return { a: 1 }; }, dispose() {} },
    z: { name: "z", after: true, async prepare() { order.push("prep-z"); return {}; },
      async solve() { order.push("solve-z"); return { z: 1 }; }, dispose() { order.push("dispose-z"); } },
  };
  let redeemed;
  const deps = {
    api: { challenge: async () => challenge("z", "a"), redeem: async (t, s) => { redeemed = s; return "/ok"; } },
    handlers, env: {}, state: "S", ui: makeUI(), texts,
  };
  const running = run(deps, noSleep);
  for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
  assert.deepEqual(order, ["prep-z", "prep-a", "solve-a-start"]);
  releaseA();
  assert.equal((await running).outcome, "success");
  assert.deepEqual(order.slice(3), ["solve-a-end", "solve-z", "dispose-z"]);
  assert.deepEqual(redeemed, [{ z: 1 }, { a: 1 }]);
});

test("an `after` handler is still solved when it is the only group", async () => {
  const h = { name: "z", after: true, async prepare() { return {}; }, async solve() { return { z: 1 }; }, dispose() {} };
  const deps = {
    api: { challenge: async () => challenge("z"), redeem: async (t, s) => s[0].z === 1 && "/ok" },
    handlers: { z: h }, env: {}, state: "S", ui: makeUI(), texts,
  };
  assert.equal((await run(deps, noSleep)).outcome, "success");
});

// Fake clock: timers fire when advance() passes their time.
const fakeClock = () => {
  let t = 0;
  let timers = [];
  return {
    now: () => t,
    setTimeout: (fn, ms) => { const h = { fn, at: t + ms }; timers.push(h); return h; },
    clearTimeout: (h) => { timers = timers.filter((x) => x !== h); },
    advance(ms) {
      t += ms;
      const due = timers.filter((x) => x.at <= t);
      timers = timers.filter((x) => x.at > t);
      due.forEach((x) => x.fn());
    },
  };
};

test("attempt deadline from expires: aborts fetch, disposes handlers, retries", async () => {
  const clock = fakeClock();
  const disposed = [];
  let signal;
  let calls = 0;
  const deps = {
    clock,
    api: {
      challenge: async (s) => { signal = s; calls++; return { ...challenge("a"), expires: 40000 }; },
      redeem: async () => "/ok",
    },
    handlers: { a: { ...fakeHandler("a", disposed), solve: () => new Promise(() => {}) } },
    env: {}, state: "S", ui: makeUI(), texts,
  };
  const sleeps = [];
  run(deps, (ms) => { sleeps.push(ms); return new Promise(() => {}); }); // parks in the retry sleep
  await new Promise((r) => setImmediate(r));
  clock.advance(34999);
  await new Promise((r) => setImmediate(r));
  assert.equal(signal.aborted, false);
  clock.advance(1);
  await new Promise((r) => setImmediate(r));
  assert.equal(signal.aborted, true);
  assert.deepEqual(disposed, ["a"]);
  assert.deepEqual(sleeps, [1000]); // deadline is a retryable error
  assert.equal(calls, 1);
});

test("deadline while fetching the challenge is retryable", async () => {
  const clock = fakeClock();
  let n = 0;
  const deps = {
    clock,
    api: {
      challenge: (s) => {
        n++;
        if (n > 1) return Promise.resolve({ ...challenge("a"), expires: 1e12 });
        return new Promise((_, rej) => s.addEventListener("abort", () => rej(new Error("aborted"))));
      },
      redeem: async () => "/ok",
    },
    handlers: { a: fakeHandler("a", []) }, env: {}, state: "S", ui: makeUI(), texts,
  };
  const p = run(deps, async () => {});
  await new Promise((r) => setImmediate(r));
  clock.advance(30000);
  assert.deepEqual(await p, { outcome: "success", returnTo: "/ok" });
  assert.equal(n, 2);
});
