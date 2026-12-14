// Flow tests with fake api, handlers and ui (no DOM, no workers).
import assert from "node:assert/strict";
import { test } from "node:test";
import { run } from "../assets/flow.js";
import { ChallengeError } from "../assets/retry.js";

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
