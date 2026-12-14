import { defineConfig } from "@playwright/test";

export const BASE_URL = "http://127.0.0.1:18080";

export default defineConfig({
  testDir: "./tests",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: process.env.CI ? "list" : "line",
  use: { baseURL: BASE_URL },
  projects: [
    { name: "chromium", use: { browserName: "chromium" } },
    { name: "firefox", use: { browserName: "firefox" } },
  ],
  webServer: {
    // Binary is built beforehand: go build -o e2e/.bin/caddy ./e2e/caddy
    command: "./.bin/caddy run --config Caddyfile --adapter caddyfile",
    url: `${BASE_URL}/__caddy_protector/widget.js`,
    // widget.js answers 200 without a cookie; the root URL would serve the challenge page.
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
