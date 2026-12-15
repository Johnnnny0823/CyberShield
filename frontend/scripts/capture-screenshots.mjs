// Capture README screenshots from a running deployment (e.g. the docker compose stack).
//   CS_DEMO_PASSWORD=<.env value> node scripts/capture-screenshots.mjs [baseUrl]            → frontend/test-output/screenshots (verification, git-ignored)
//   CS_DEMO_PASSWORD=<.env value> node scripts/capture-screenshots.mjs [baseUrl] --readme   → docs/screenshots (explicitly regenerate README images)
// Uses only the seeded synthetic demo tenant (data is labelled 示範資料).
import { mkdirSync } from "node:fs";
import path from "node:path";
import { chromium } from "playwright";

const args = process.argv.slice(2);
const readme = args.includes("--readme");
const base = args.find((a) => !a.startsWith("--")) ?? "http://127.0.0.1:3000";
const password = process.env.CS_DEMO_PASSWORD;
if (!password) throw new Error("set CS_DEMO_PASSWORD");
const out = readme
  ? path.resolve(import.meta.dirname, "../../docs/screenshots")
  : path.resolve(import.meta.dirname, "../test-output/screenshots");
mkdirSync(out, { recursive: true });

const browser = await chromium.launch();

async function session(viewport, isMobile = false) {
  const ctx = await browser.newContext({
    viewport,
    deviceScaleFactor: isMobile ? 2 : 1,
    isMobile,
    hasTouch: isMobile,
    locale: "zh-TW",
  });
  const page = await ctx.newPage();
  await page.goto(`${base}/login`);
  await page.getByLabel("電子郵件").fill("owner@demo-a.test");
  await page.getByLabel("密碼").fill(password);
  await page.getByRole("button", { name: "登入" }).click();
  await page.waitForURL((u) => !u.pathname.startsWith("/login"));
  return { ctx, page };
}

async function shot(page, name, url, { wait, full = false, before } = {}) {
  if (url) await page.goto(`${base}${url}`);
  if (before) await before(page);
  if (wait) await wait(page);
  await page.waitForLoadState("networkidle");
  await page.screenshot({ path: path.join(out, `${name}.png`), fullPage: full });
  console.log("saved", name);
}

// login page (logged out)
{
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 }, locale: "zh-TW" });
  const page = await ctx.newPage();
  await shot(page, "01-login", "/login");
  await ctx.close();
}

const { ctx, page } = await session({ width: 1440, height: 900 });
await shot(page, "02-dashboard", "/", { wait: (p) => p.getByRole("heading", { name: "資安總覽" }).waitFor() });
await shot(page, "03-findings", "/findings", { wait: (p) => p.getByTestId("finding-row").first().waitFor() });
await shot(page, "04-finding-playbook", "/findings", {
  before: async (p) => {
    await p.getByTestId("finding-row").first().waitFor();
    await p.getByTestId("finding-row").filter({ hasText: "MSG-CREDENTIAL-REQUEST" }).first().getByRole("link").click();
  },
  wait: (p) => p.getByTestId("playbook-item").first().waitFor({ timeout: 15000 }),
  full: true,
});
await shot(page, "05-knowledge-timeline", "/knowledge", {
  wait: async (p) => {
    await p.getByTestId("tw-row").first().waitFor({ timeout: 15000 });
    await p.getByTestId("tw-timeline").scrollIntoViewIfNeeded();
  },
});
await shot(page, "06-message-check", "/check/message", {
  before: async (p) => {
    await p
      .locator("textarea")
      .first()
      .fill("【微軟】您的帳號異常，請立即點擊 https://secure-login-microsoft.example/verify 輸入密碼");
    // the sample is synthetic: label it so (never the default "authorized_real")
    await p.getByLabel("資料來源", { exact: true }).selectOption("synthetic");
    await p
      .getByRole("button", { name: /分析|檢查/ })
      .first()
      .click();
  },
  wait: (p) => p.getByText("MSG-CREDENTIAL-REQUEST").first().waitFor({ timeout: 15000 }),
  full: true,
});
await shot(page, "07-events-graph", "/events");
await shot(page, "08-federation", "/federation");
// verification only (not a README image): 165 intel status on the settings page (DEMO §2 step 9)
if (!readme) await shot(page, "12-settings-intel", "/settings", { full: true });
await ctx.close();

const m = await session({ width: 390, height: 844 }, true);
await shot(m.page, "09-mobile-dashboard", "/", { wait: (p) => p.getByRole("heading", { name: "資安總覽" }).waitFor() });
await shot(m.page, "10-mobile-knowledge", "/knowledge", {
  wait: (p) => p.getByTestId("tw-row").first().waitFor({ timeout: 15000 }),
});
await m.page.getByRole("button", { name: "展開選單" }).click();
await shot(m.page, "11-mobile-menu-open", null, {
  wait: (p) => p.getByRole("navigation", { name: "主選單" }).waitFor(),
});
await m.ctx.close();
await browser.close();
