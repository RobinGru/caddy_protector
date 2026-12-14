import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ChallengeError, MAX_RETRY_AFTER_S, decideRetry, errorForStatus, parseRetryAfter,
} from "../assets/retry.js";
import { createApi, safeReturnTo } from "../assets/api.js";

test("403 is a deliberate rejection and never retried", () => {
  const err = errorForStatus(403);
  assert.equal(err.kind, "denied");
  for (const tries of [0, 1, 2]) assert.equal(decideRetry(err, tries).action, "denied");
});

test("technical statuses retry at most twice, then fail", () => {
  for (const status of [409, 410, 500, 503]) {
    const err = errorForStatus(status);
    assert.equal(err.kind, "retryable");
    assert.deepEqual(decideRetry(err, 0), { action: "retry", delayMs: 1000, rateLimited: false });
    assert.equal(decideRetry(err, 1).action, "retry");
    assert.equal(decideRetry(err, 2).action, "fail");
  }
});

test("400 is fatal (malformed request, no retry)", () => {
  const err = errorForStatus(400);
  assert.equal(err.kind, "fatal");
  assert.equal(decideRetry(err, 0).action, "fail");
});

test("410 state_expired requests a reload, other 410 stays retryable", () => {
  assert.equal(decideRetry(errorForStatus(410, null, "state_expired"), 0).action, "reload");
  assert.equal(decideRetry(errorForStatus(410, null, "expired"), 0).action, "retry");
  assert.equal(decideRetry(errorForStatus(410), 2).action, "fail");
});

test("429 honours Retry-After (capped) and defaults to 2s", () => {
  assert.deepEqual(decideRetry(errorForStatus(429, "5"), 0), { action: "retry", delayMs: 5000, rateLimited: true });
  assert.equal(decideRetry(errorForStatus(429, "9999"), 0).delayMs, MAX_RETRY_AFTER_S * 1000);
  assert.equal(decideRetry(errorForStatus(429, null), 0).delayMs, 2000);
  assert.equal(decideRetry(errorForStatus(429, "abc"), 0).delayMs, 2000);
  assert.equal(decideRetry(errorForStatus(429, "1"), 2).action, "fail");
});

test("503 honours Retry-After (capped), defaults to 1s, not flagged rate limited without header", () => {
  assert.deepEqual(decideRetry(errorForStatus(503, "4"), 0), { action: "retry", delayMs: 4000, rateLimited: true });
  assert.equal(decideRetry(errorForStatus(503, "9999"), 0).delayMs, MAX_RETRY_AFTER_S * 1000);
  assert.deepEqual(decideRetry(errorForStatus(503, null), 0), { action: "retry", delayMs: 1000, rateLimited: false });
  assert.equal(decideRetry(errorForStatus(503, "1"), 2).action, "fail");
});

test("errors carry the HTTP status", () => {
  assert.equal(errorForStatus(429, "1").status, 429);
  assert.equal(errorForStatus(500).status, 500);
});

test("fatal errors are not retried; unknown errors count as retryable", () => {
  assert.equal(decideRetry(new ChallengeError("fatal", "x"), 0).action, "fail");
  assert.equal(decideRetry(new Error("boom"), 0).action, "retry");
  assert.equal(decideRetry(new Error("boom"), 2).action, "fail");
});

test("parseRetryAfter", () => {
  assert.equal(parseRetryAfter("3"), 3);
  assert.equal(parseRetryAfter("0"), 0);
  assert.equal(parseRetryAfter("-4"), 0);
  assert.equal(parseRetryAfter(null), 0);
});

test("safeReturnTo accepts only same-origin absolute paths", () => {
  assert.equal(safeReturnTo("/a/b?x=1"), "/a/b?x=1");
  for (const bad of ["//evil.test", "/\\evil.test", "https://evil.test", "javascript:1", "", undefined, 5]) {
    assert.equal(safeReturnTo(bad), "/");
  }
});

test("api maps error bodies: reason parsed, non-JSON body ignored", async () => {
  const respond = (status, body) => async () => ({
    ok: false, status,
    headers: { get: () => null },
    json: async () => { if (body === undefined) throw new SyntaxError("no json"); return body; },
  });
  const redeem = (fetchFn) => createApi("/p/", fetchFn).redeem("t", [], "s");
  await assert.rejects(redeem(respond(410, { success: false, reason: "state_expired" })), { kind: "reload" });
  await assert.rejects(redeem(respond(410, undefined)), { kind: "retryable" });
  await assert.rejects(redeem(respond(400, { success: false, reason: "invalid" })), { kind: "fatal" });
  await assert.rejects(redeem(respond(403, undefined)), { kind: "denied" });
});
