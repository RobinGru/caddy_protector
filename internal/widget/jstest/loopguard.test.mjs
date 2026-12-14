import assert from "node:assert/strict";
import { test } from "node:test";
import { MAX_REDEEMS, WINDOW_MS, createLoopGuard } from "../assets/loopguard.js";

const memStorage = () => {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) };
};

test("trips after MAX_REDEEMS successful redeems of the same returnTo", () => {
  const g = createLoopGuard(memStorage(), () => 1000);
  assert.equal(g.tripped("/a"), false);
  for (let i = 1; i < MAX_REDEEMS; i++) { g.recordSuccess("/a"); assert.equal(g.tripped("/a"), false); }
  g.recordSuccess("/a");
  assert.equal(g.tripped("/a"), true);
});

test("other returnTo starts a new count", () => {
  const g = createLoopGuard(memStorage(), () => 1000);
  g.recordSuccess("/a"); g.recordSuccess("/a");
  assert.equal(g.tripped("/b"), false);
  g.recordSuccess("/b");
  assert.equal(g.tripped("/a"), false);
  assert.equal(g.tripped("/b"), false);
});

test("entries expire after the window", () => {
  let t = 0;
  const g = createLoopGuard(memStorage(), () => t);
  g.recordSuccess("/a"); g.recordSuccess("/a");
  assert.equal(g.tripped("/a"), true);
  t = WINDOW_MS;
  assert.equal(g.tripped("/a"), false);
  g.recordSuccess("/a");
  assert.equal(g.tripped("/a"), false);
});

test("reset clears the counter", () => {
  const g = createLoopGuard(memStorage(), () => 0);
  g.recordSuccess("/a"); g.recordSuccess("/a");
  g.reset();
  assert.equal(g.tripped("/a"), false);
});

test("unavailable, throwing or corrupt storage never trips", () => {
  const none = createLoopGuard(null);
  none.recordSuccess("/a"); none.recordSuccess("/a"); none.reset();
  assert.equal(none.tripped("/a"), false);

  const boom = () => { throw new Error("denied"); };
  const throwing = createLoopGuard({ getItem: boom, setItem: boom, removeItem: boom });
  throwing.recordSuccess("/a"); throwing.reset();
  assert.equal(throwing.tripped("/a"), false);

  const corrupt = memStorage();
  corrupt.setItem("cp-redeems", "{nope");
  const g = createLoopGuard(corrupt, () => 0);
  assert.equal(g.tripped("/a"), false);
  g.recordSuccess("/a");
  assert.equal(g.tripped("/a"), false);
});

test("trips by page URL even if the server normalized returnTo differently", () => {
  const g = createLoopGuard(memStorage(), () => 1000);
  for (let i = 0; i < MAX_REDEEMS; i++) g.recordSuccess("/a?x=1", "/a?x=1#frag%41");
  assert.equal(g.tripped("/a?x=1#frag%41"), true);
  assert.equal(g.tripped("/a?x=1"), true);
  assert.equal(g.tripped("/other"), false);
});
