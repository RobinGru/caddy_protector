// Rendering only: owns all DOM access of the challenge page (ids from
// challenge_template.html). Runtime messages use the server-selected language.

const german = {
  solving: "Prüfung läuft …",
  redeeming: "Weiterleitung …",
  retrying: "Neuer Versuch …",
  waiting: "Bitte einen Moment warten …",
  denied: "Zugriff verweigert.",
  failed: "Die Sicherheitsprüfung ist fehlgeschlagen.",
  noCookies: "Cookies sind erforderlich.",
  unsupported: "Dieser Browser wird nicht unterstützt.",
  badConfig: "Die Seite ist fehlerhaft konfiguriert.",
};

const english = {
  solving: "Checking …",
  redeeming: "Redirecting …",
  retrying: "Trying again …",
  waiting: "Please wait a moment …",
  denied: "Access denied.",
  failed: "The security check failed.",
  noCookies: "Cookies are required.",
  unsupported: "This browser is not supported.",
  badConfig: "This page is misconfigured.",
};

export function getTexts(language) {
  return language === "en" ? english : german;
}

export function createUI(doc) {
  const byId = (id) => doc.getElementById(id);
  const statusEl = byId("cp-status");
  const barEl = byId("cp-progress");
  const retryEl = byId("cp-retry");
  const root = doc.documentElement;

  return {
    status(text) { statusEl.textContent = text; },
    progress(fraction) { barEl.value = Math.round(fraction * 100); },
    // Back to the running state (also used before each automatic retry).
    reset() {
      root.classList.remove("cp-failed");
      barEl.hidden = false;
      retryEl.hidden = true;
      barEl.value = 0;
    },
    fail(text, canRetry) {
      root.classList.add("cp-failed");
      barEl.hidden = true;
      statusEl.textContent = text;
      retryEl.hidden = !canRetry;
      if (canRetry) retryEl.focus();
    },
    onRetryClick(fn) { retryEl.addEventListener("click", fn); },
  };
}
