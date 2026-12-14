// Error taxonomy and retry policy. Pure functions, no DOM, no timers.

export const MAX_RETRIES = 2;
export const MAX_RETRY_AFTER_S = 30;
const DEFAULT_RATE_LIMIT_WAIT_S = 2;

// kind: "denied"    deliberate rejection by the server, never retried
//       "retryable" technical failure, retried with a fresh challenge
//       "fatal"     cannot succeed by retrying (malformed request, unsupported protocol)
//       "reload"    the page's return state expired; a page reload gets a fresh one
export class ChallengeError extends Error {
  constructor(kind, message, retryAfterS = 0, status = 0) {
    super(message);
    this.kind = kind;
    this.retryAfterS = retryAfterS;
    this.status = status;
  }
}

// Parses a Retry-After header value given in seconds; 0 if absent or invalid.
export function parseRetryAfter(value) {
  const s = Number.parseInt(value, 10);
  return Number.isFinite(s) && s > 0 ? Math.min(s, MAX_RETRY_AFTER_S) : 0;
}

// Maps a non-2xx HTTP status (plus the optional "reason" of the JSON body) to
// a ChallengeError. Contract: 403 deliberate, 400 malformed (no retry),
// 410 state_expired -> reload, 429/503 honour Retry-After, the rest is technical.
export function errorForStatus(status, retryAfterHeader = null, reason = "") {
  if (status === 403) return new ChallengeError("denied", "http 403");
  if (status === 400) return new ChallengeError("fatal", "http 400");
  if (status === 410 && reason === "state_expired") {
    return new ChallengeError("reload", "state expired");
  }
  if (status === 429) {
    const wait = parseRetryAfter(retryAfterHeader) || DEFAULT_RATE_LIMIT_WAIT_S;
    return new ChallengeError("retryable", "http 429", wait, status);
  }
  if (status === 503) {
    return new ChallengeError("retryable", "http 503", parseRetryAfter(retryAfterHeader), status);
  }
  return new ChallengeError("retryable", `http ${status}`, 0, status);
}

// Decides what to do after attempt number `tries` (0-based) failed with err.
// Returns {action: "denied" | "reload" | "fail" | "retry", delayMs, rateLimited}.
export function decideRetry(err, tries, maxRetries = MAX_RETRIES) {
  const kind = err instanceof ChallengeError ? err.kind : "retryable";
  if (kind === "denied" || kind === "reload") {
    return { action: kind, delayMs: 0, rateLimited: false };
  }
  if (kind === "fatal" || tries >= maxRetries) {
    return { action: "fail", delayMs: 0, rateLimited: false };
  }
  const waitS = (err instanceof ChallengeError && err.retryAfterS) || 1;
  return {
    action: "retry",
    delayMs: waitS * 1000,
    rateLimited: err instanceof ChallengeError && err.retryAfterS > 0,
  };
}
