// HTTP client for the challenge endpoints. Translates all failures into
// ChallengeError (see retry.js); knows nothing about solving or the DOM.
import { ChallengeError, errorForStatus } from "./retry.js";

export function createApi(endpoint, fetchFn = fetch) {
  const post = async (path, body, signal) => {
    let res;
    try {
      res = await fetchFn(endpoint + path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        credentials: "same-origin",
        cache: "no-store",
        signal,
      });
    } catch (err) {
      throw new ChallengeError("retryable", `network: ${err.message}`);
    }
    if (!res.ok) {
      // The body is optional; anything but a JSON object with "reason" is ignored.
      const body = await res.json().catch(() => null);
      throw errorForStatus(res.status, res.headers.get("Retry-After"), body && body.reason);
    }
    try {
      return await res.json();
    } catch {
      throw new ChallengeError("retryable", "invalid response");
    }
  };

  return {
    // Cap format-2 challenge: {token, challenges: [{protocol, payload}], ...}
    async challenge(signal) {
      const ch = await post("challenge", {}, signal);
      if (!ch || typeof ch.token !== "string" || !Array.isArray(ch.challenges) ||
          ch.challenges.length === 0) {
        throw new ChallengeError("retryable", "invalid challenge");
      }
      return ch;
    },
    // Resolves to the validated returnTo path.
    async redeem(token, solutions, state, signal) {
      const res = await post("redeem", { token, solutions, state }, signal);
      if (!res || res.success !== true) throw new ChallengeError("retryable", "redeem failed");
      return safeReturnTo(res.returnTo);
    },
  };
}

// Only same-origin absolute paths are followed after a successful redeem.
export function safeReturnTo(value) {
  return typeof value === "string" && /^\/(?![/\\])/.test(value) ? value : "/";
}
