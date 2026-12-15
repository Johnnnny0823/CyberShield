import { defineConfig, devices } from "@playwright/test";

const API_PORT = 8010;
const WEB_PORT = 3010;
export const DEMO_PASSWORD = process.env.CS_DEMO_PASSWORD ?? "e2e-demo-password-not-secret";

// Two modes:
//  - default: start an isolated stack (fresh cybershield_e2e DB, API + worker thread, vite preview of the
//    production build with the same security headers as the container, ADR-046).
//  - CS_E2E_BASE_URL set (e.g. http://127.0.0.1:3000): run against an already-running deployment such as the
//    docker compose stack (seeded with `app.cli seed-demo`; CS_DEMO_PASSWORD must match). No servers started.
const external = process.env.CS_E2E_BASE_URL;
// CI builds once in its own step; CS_E2E_PREBUILT=1 reuses that build. The build does not depend on the API
// URL: `vite preview` proxies /api to CS_API_URL at run time.
const buildCmd = process.env.CS_E2E_PREBUILT === "1" ? "" : "npx vite build && ";

export default defineConfig({
  testDir: "./e2e",
  timeout: 90_000,
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"], ["json", { outputFile: "test-results/e2e-results.json" }]],
  use: { baseURL: external ?? `http://127.0.0.1:${WEB_PORT}`, trace: "retain-on-failure", locale: "zh-TW" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: external
    ? undefined
    : [
        {
          command: `uv run python scripts/e2e_server.py --port ${API_PORT}`,
          cwd: "../backend",
          url: `http://127.0.0.1:${API_PORT}/healthz`,
          timeout: 180_000,
          reuseExistingServer: false,
          env: { CS_DEMO_PASSWORD: DEMO_PASSWORD },
        },
        {
          command: `${buildCmd}npx vite preview --port ${WEB_PORT} --host 127.0.0.1 --strictPort`,
          url: `http://127.0.0.1:${WEB_PORT}/login`,
          timeout: 300_000,
          reuseExistingServer: false,
          env: { CS_API_URL: `http://127.0.0.1:${API_PORT}` },
        },
      ],
});
