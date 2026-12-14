// Guards against an endless solve -> redirect -> challenge loop when the allow
// cookie is not accepted afterwards. Pure: storage and clock are injected.

export const MAX_REDEEMS = 2;
export const WINDOW_MS = 2 * 60 * 1000;
const KEY = "cp-redeems";

// storage: sessionStorage-like object or null (no guard then).
export function createLoopGuard(storage, now = Date.now) {
  const read = () => {
    try {
      const v = JSON.parse(storage.getItem(KEY));
      if (v && typeof v.returnTo === "string" && Number.isFinite(v.count) && Number.isFinite(v.ts)) return v;
    } catch { /* unavailable or corrupt: treated as empty */ }
    return null;
  };
  const write = (v) => {
    try { storage.setItem(KEY, JSON.stringify(v)); } catch { /* guard disabled */ }
  };
  // The server normalizes returnTo, so the page's own URL (`here`) may differ
  // from it; an entry therefore matches either the server's returnTo or the
  // page URL the redeem happened on.
  const current = (key) => {
    const v = storage && read();
    return v && (v.returnTo === key || v.here === key) && now() - v.ts >= 0 && now() - v.ts < WINDOW_MS ? v : null;
  };

  return {
    // True if this page (path+search as seen by the browser) was already
    // redeemed successfully MAX_REDEEMS times recently.
    tripped(here) {
      const v = current(here);
      return v !== null && v.count >= MAX_REDEEMS;
    },
    // Call after a successful redeem, before redirecting: returnTo is the
    // server's value, here the page URL the challenge was served on.
    recordSuccess(returnTo, here = returnTo) {
      if (!storage) return;
      const v = current(here) || current(returnTo);
      write({ returnTo, here, count: v ? v.count + 1 : 1, ts: now() });
    },
    reset() {
      if (!storage) return;
      try { storage.removeItem(KEY); } catch { /* ignore */ }
    },
  };
}
