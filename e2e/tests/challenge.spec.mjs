import { test, expect } from "@playwright/test";

const PROTECTED = "/some/path?a=1&b=two";
const REDEEM = "**/__caddy_protector/redeem";
const CHALLENGE = "**/__caddy_protector/challenge";

const challengeVisible = (page) => expect(page.locator("#cp-status")).toBeVisible();

test("happy path: solve, redirect with query, cookie, no second challenge", async ({ page, context }) => {
  await page.goto(PROTECTED);
  await page.waitForURL("**/some/path?a=1&b=two");
  await expect(page.locator("body")).toHaveText("protected ok");
  expect((await context.cookies()).map((c) => c.name)).toContain("caddy_protector");

  let challengeRequests = 0;
  page.on("request", (r) => r.url().endsWith("/__caddy_protector/challenge") && challengeRequests++);
  await page.goto(PROTECTED);
  await expect(page.locator("body")).toHaveText("protected ok");
  expect(challengeRequests).toBe(0);
});

test("default CSP: no violations while solving", async ({ page }) => {
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) =>
      console.error(`CSPVIOLATION ${e.violatedDirective} ${e.blockedURI}`));
  });
  const consoleCsp = [];
  page.on("console", (m) => /content.security.policy|CSPVIOLATION/i.test(m.text()) && consoleCsp.push(m.text()));

  const response = await page.goto(PROTECTED);
  expect(response.headers()["content-security-policy"]).toContain("script-src 'nonce-");
  await page.waitForURL("**/some/path?a=1&b=two");
  expect(consoleCsp).toEqual([]);
});

test("cookie is bound to the User-Agent", async ({ page, context, browser }) => {
  await page.goto(PROTECTED);
  await page.waitForURL("**/some/path?a=1&b=two");
  const cookies = await context.cookies();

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
