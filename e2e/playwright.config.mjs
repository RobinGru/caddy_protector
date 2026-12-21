import { defineConfig } from "@playwright/test";

// IPv6 loopback: under WSL mirrored networking with its firewall, connections to a
// closed IPv4 loopback port time out (~2 min) instead of being refused, which
// stalls Playwright's pre-start port check.
export const BASE_URL = "http://[::1]:18080";
// Second site of the same Caddy process, with block_automated_browsers.
export const BLOCKING_URL = "http://[::1]:18081";
// Third site with block_agents none.
export const AGENTS_NONE_URL = "http://[::1]:18082";

export default defineConfig({
  testDir: "./tests",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: process.env.CI ? "list" : "line",
  use: { baseURL: BASE_URL, locale: "de-DE" },
  projects: [
    { name: "chromium", use: { browserName: "chromium" } },
    { name: "firefox", use: { browserName: "firefox" } },
  ],
  webServer: {
    // Binary is built beforehand: go build -o e2e/.bin/caddy ./e2e/caddy
    command: "./.bin/caddy run --config Caddyfile --adapter caddyfile",
    // Both listeners are up when the Caddy process runs, one check suffices.
    url: `${BASE_URL}/__caddy_protector/widget.js`,
    // widget.js answers 200 without a cookie; the root URL would serve the challenge page.
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
