import { test, expect } from "@playwright/test";
import { AGENTS_NONE_URL, BLOCKING_URL } from "../playwright.config.mjs";

const PROTECTED = "/some/path?a=1&b=two";
const REDEEM = "**/__caddy_protector/redeem";
const CHALLENGE = "**/__caddy_protector/challenge";

const challengeVisible = (page) => expect(page.locator("#cp-status")).toBeVisible();

test("happy path: solve, redirect with query, cookie, no second challenge", async ({ page, context }) => {
  let redeemBody;
  page.on("request", (r) => r.url().endsWith("/__caddy_protector/redeem") && (redeemBody = r.postDataJSON()));
  await page.goto(PROTECTED);
  await page.waitForURL("**/some/path?a=1&b=two");
  await expect(page.locator("body")).toHaveText("protected ok");
  expect((await context.cookies()).map((c) => c.name)).toContain("caddy_protector");

  // hashwx solutions plus exactly one instrumentation result {instr: {i, state, d}}.
  const instr = redeemBody.solutions.filter((s) => s.instr);
  expect(redeemBody.solutions.length).toBeGreaterThan(1);
  expect(instr).toHaveLength(1);
  expect(redeemBody.solutions.at(-1)).toBe(instr[0]);
  expect(Object.keys(instr[0].instr).sort()).toEqual(["d", "i", "state"]);
  expect(redeemBody.solutions.filter((s) => s.nonce !== undefined)).toHaveLength(redeemBody.solutions.length - 1);

  let challengeRequests = 0;
  page.on("request", (r) => r.url().endsWith("/__caddy_protector/challenge") && challengeRequests++);
  await page.goto(PROTECTED);
  await expect(page.locator("body")).toHaveText("protected ok");
  expect(challengeRequests).toBe(0);
});

test("default CSP: no violations while solving", async ({ page, context }) => {
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) =>
      console.error(`CSPVIOLATION ${location.href}|${e.sourceFile}|${e.violatedDirective}|${e.blockedURI}`));
  });
  // Only the instrumentation probe may hit the eval restriction: it runs in the
  // about:srcdoc iframe and is expected to be blocked from eval / new Function.
  const evalFromProbe = /eval|function/i;
  const consoleCsp = [];
  page.on("console", (m) => {
    const text = m.text();
    if (!/content.security.policy|CSPVIOLATION/i.test(text)) return;
    const [href, , directive, blocked] = text.startsWith("CSPVIOLATION ") ? text.slice(13).split("|") : [];
    const probe = href !== undefined
      ? href === "about:srcdoc" && /^script-src/.test(directive) && blocked === "eval"
      : m.location().url === "about:srcdoc" && evalFromProbe.test(text);
    if (!probe) consoleCsp.push(text);
  });

  const response = await page.goto(PROTECTED);
  expect(response.headers()["content-security-policy"]).toContain("script-src 'nonce-");
  await expect(page.locator("body")).toHaveText("protected ok");
  expect((await context.cookies()).map((c) => c.name)).toContain("caddy_protector");
  expect(consoleCsp).toEqual([]);
});

test("cookie is bound to the User-Agent", async ({ page, context, browser }) => {
  await page.goto(PROTECTED);
  await expect(page.locator("body")).toHaveText("protected ok");
  const cookies = await context.cookies();
  expect(cookies.map((c) => c.name)).toContain("caddy_protector");

  const other = await browser.newContext({ userAgent: "e2e-other-agent/1.0" });
  await other.addCookies(cookies);
  const otherPage = await other.newPage();
  const response = await otherPage.goto(PROTECTED);
  expect(response.headers()["content-security-policy"]).toBeTruthy();
  await challengeVisible(otherPage);
  await other.close();
});

test("rejection shows 'Zugriff verweigert' without retry", async ({ page }) => {
  let redeems = 0;
  await page.route(REDEEM, (route) => {
    redeems++;
    return route.fulfill({
      status: 403,
      contentType: "application/json",
      body: JSON.stringify({ success: false, reason: "invalid_solution" }),
    });
  });
  await page.goto(PROTECTED);
  await expect(page.locator("#cp-status")).toContainText("Zugriff verweigert");
  await page.waitForTimeout(1500);
  expect(redeems).toBe(1);
});

test("without WebAssembly: unsupported message, no challenge request", async ({ page }) => {
  await page.addInitScript(() => { delete globalThis.WebAssembly; });
  let challenges = 0;
  await page.route(CHALLENGE, (route) => { challenges++; return route.continue(); });
  await page.goto(PROTECTED);
  await expect(page.locator("#cp-status")).toContainText("nicht unterstützt");
  await page.waitForTimeout(500);
  expect(challenges).toBe(0);
});

test("loop guard: cookie never accepted -> stops after 2 rounds in failed state", async ({ page }) => {
  let challenges = 0;
  await page.route(CHALLENGE, (route) => { challenges++; return route.continue(); });
  // Redeem "succeeds" without Set-Cookie, so the challenge page is served again.
  await page.route(REDEEM, (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ success: true, returnTo: PROTECTED }),
  }));
  await page.goto(PROTECTED);
  await expect(page.locator("#cp-status")).toContainText("fehlgeschlagen", { timeout: 20000 });
  await expect(page.locator("#cp-retry")).toBeVisible();
  expect(challenges).toBe(2);
  await page.waitForTimeout(1500);
  expect(challenges).toBe(2);
});

test("429 on redeem: retried once with the same token, flow succeeds", async ({ page }) => {
  const tokens = [];
  let challenges = 0;
  page.on("request", (r) => r.url().endsWith("/__caddy_protector/challenge") && challenges++);
  await page.route(REDEEM, (route) => {
    tokens.push(route.request().postDataJSON().token);
    if (tokens.length === 1) {
      return route.fulfill({
        status: 429,
        headers: { "Retry-After": "1" },
        contentType: "application/json",
        body: JSON.stringify({ success: false }),
      });
    }
    return route.continue();
  });
  await page.goto(PROTECTED);
  await expect(page.locator("body")).toHaveText("protected ok", { timeout: 15000 });
  expect(tokens).toHaveLength(2);
  expect(tokens[1]).toBe(tokens[0]);
  expect(challenges).toBe(1);
});

test("cookies disabled: message, no challenge request", async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(Navigator.prototype, "cookieEnabled", { get: () => false, configurable: true });
  });
  let challenges = 0;
  await page.route(CHALLENGE, (route) => { challenges++; return route.continue(); });
  await page.goto(PROTECTED);
  await expect(page.locator("#cp-status")).toContainText("Cookies sind erforderlich.");
  await page.waitForTimeout(500);
  expect(challenges).toBe(0);
});

test("block_automated_browsers: Playwright is detected and rejected", async ({ page, context }) => {
  const redeem = page.waitForResponse((r) => r.url().endsWith("/__caddy_protector/redeem"));
  await page.goto(`${BLOCKING_URL}${PROTECTED}`);
  const response = await redeem;
  expect(response.status()).toBe(403);
  expect((await response.json()).reason).toBe("instr_automated_browser");
  await expect(page.locator("#cp-status")).toContainText("Zugriff verweigert");
  expect((await context.cookies()).map((c) => c.name)).not.toContain("caddy_protector");
});

const AGENT_UA = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot";

test("block_agents identified (default): agent User-Agent is rejected", async ({ browser }) => {
  const context = await browser.newContext({ userAgent: AGENT_UA });
  const page = await context.newPage();
  const redeem = page.waitForResponse((r) => r.url().endsWith("/__caddy_protector/redeem"));
  await page.goto(PROTECTED);
  const response = await redeem;
  expect(response.status()).toBe(403);
  expect((await response.json()).reason).toBe("behavior_agent");
  await expect(page.locator("#cp-status")).toContainText("Zugriff verweigert");
  expect((await context.cookies()).map((c) => c.name)).not.toContain("caddy_protector");
  await context.close();
});

test("block_agents none: agent User-Agent passes", async ({ browser }) => {
  const context = await browser.newContext({ userAgent: AGENT_UA });
  const page = await context.newPage();
  await page.goto(`${AGENTS_NONE_URL}${PROTECTED}`);
  await page.waitForURL("**/some/path?a=1&b=two");
  await expect(page.locator("body")).toHaveText("protected ok");
  expect((await context.cookies()).map((c) => c.name)).toContain("caddy_protector");
  await context.close();
});

test("cookie of one policy is not valid on a site with a different policy", async ({ page, context, browser }) => {
  await page.goto(PROTECTED);
  await expect(page.locator("body")).toHaveText("protected ok");
  const cookies = await context.cookies();
  expect(cookies.map((c) => c.name)).toContain("caddy_protector");

  // Same host, same secret, different policy (other port): the cookie must not be accepted.
  // Same User-Agent, so only the policy can make the difference.
  const other = await browser.newContext({ userAgent: await page.evaluate(() => navigator.userAgent) });
  await other.addCookies(cookies.map(({ name, value, domain, path }) => ({ name, value, domain, path })));
  const first = await other.request.get(`${AGENTS_NONE_URL}${PROTECTED}`);
  expect(await first.text()).toContain("caddy-protector-config");
  await other.close();
});
