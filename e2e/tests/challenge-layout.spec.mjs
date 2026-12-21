import { expect, test } from "@playwright/test";

const viewports = [
  { width: 320, height: 568, colorScheme: "dark", reducedMotion: "reduce" },
  { width: 1440, height: 900, colorScheme: "light", reducedMotion: "no-preference" },
];

for (const { width, height, colorScheme, reducedMotion } of viewports) {
  test(`challenge page fits a ${width}px viewport with ${colorScheme} appearance`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    await page.emulateMedia({ colorScheme, reducedMotion });
    // Observe the default presentation without starting the verification flow.
    await page.route("**/__caddy_protector/widget.js?*", (route) => route.abort());
    await page.goto("/layout");
    const card = page.getByRole("main", { name: "Sicherheitsprüfung" });
    await expect(card).toBeVisible();
    await expect(card).toHaveCSS("background-color",
      colorScheme === "dark" ? "rgb(21, 32, 51)" : "rgb(255, 255, 255)");
    await expect(card).toHaveCSS("animation-name", reducedMotion === "reduce" ? "none" : "cp-appear");
    await expect(page.getByRole("progressbar", { name: "Fortschritt der Prüfung" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Erneut versuchen" })).toBeHidden();
    const box = await card.boundingBox();
    expect(box.x).toBeGreaterThan(0);
    expect(box.x + box.width).toBeLessThan(width);
    expect(box.y + box.height).toBeLessThan(height);
  });
}

test.describe("challenge without JavaScript", () => {
  test.use({ javaScriptEnabled: false, viewport: { width: 320, height: 568 } });

  test("explains what to do without showing an active progress bar", async ({ page }) => {
    await page.goto("/layout");
    const notice = page.locator(".cp-noscript");
    await expect(notice).toBeVisible();
    await expect(notice).toHaveText("Aktiviere JavaScript, um fortzufahren.");
    await expect(page.locator("#cp-progress")).toBeHidden();
    await expect(page.locator("#cp-status")).toBeHidden();
  });
});

test.describe("English browser", () => {
  test.use({ locale: "en-GB", viewport: { width: 320, height: 568 } });

  test("renders the initial page and browser support notice in English", async ({ page }) => {
    await page.addInitScript(() => {
      Object.defineProperty(window, "WebAssembly", { value: undefined });
    });
    const response = await page.goto("/layout");
    expect(response.headers()["content-language"]).toBe("en");
    expect(response.headers().vary).toContain("Accept-Language");
    await expect(page.locator("html")).toHaveAttribute("lang", "en");
    await expect(page).toHaveTitle("Security check");
    await expect(page.getByRole("main", { name: "Security check" })).toBeVisible();
    await expect(page.getByRole("status")).toHaveText("This browser is not supported.");
  });
});
