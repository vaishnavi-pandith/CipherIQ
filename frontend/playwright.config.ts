import { defineConfig, devices } from "@playwright/test";

const PORT = Number(process.env.E2E_PORT ?? 5180);

/**
 * Browser journeys for the Sprint 1 console. Runs against the Vite dev server in MOCK MODE
 * (labelled synthetic fixtures), so it needs no backend and is deterministic in CI.
 */
export default defineConfig({
  testDir: "./e2e",
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  workers: 2,
  timeout: 45_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } } }],
  // Production build served by `vite preview`: tests the real bundle (code splitting included) and avoids
  // dev-server dependency re-optimization reloading pages mid-test.
  webServer: {
    command: `npm run build && npx vite preview --port ${PORT} --strictPort --host 127.0.0.1`,
    url: `http://127.0.0.1:${PORT}/overview`,
    reuseExistingServer: !process.env.CI,
    timeout: 240_000,
    env: { VITE_USE_MOCKS: "true", VITE_API_BASE_URL: "" },
  },
});
