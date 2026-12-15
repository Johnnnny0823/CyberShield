// Screenshots of the exposure page for a demo tenant (ADR-045). Output: test-output/screenshots (git-ignored).
//   CS_DEMO_PASSWORD=<.env value> node scripts/capture-exposure.mjs [baseUrl] [assetName]
import { mkdirSync } from "node:fs";
import { chromium } from "playwright";

const base = process.argv[2] ?? "http://127.0.0.1:3000";
const assetName = process.argv[3] ?? "公司對外網路（合成示範）";
const password = process.env.CS_DEMO_PASSWORD;
if (!password) throw new Error("set CS_DEMO_PASSWORD");
const out = "test-output/screenshots";
mkdirSync(out, { recursive: true });

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, locale: "zh-TW" });
await page.goto(`${base}/login`);
await page.getByLabel("電子郵件").fill("owner@demo-a.test");
await page.getByLabel("密碼", { exact: true }).fill(password);
await page.getByRole("button", { name: "登入" }).click();
await page.waitForURL((u) => !u.pathname.startsWith("/login"), { timeout: 30000 });
await page.goto(`${base}/exposure`);
const select = page.getByLabel("關聯資產");
await select.waitFor();
const value = await select.locator("option", { hasText: assetName }).getAttribute("value");
await select.selectOption(value);
await page.getByRole("heading", { name: /外部曝險改善報告/ }).waitFor({ timeout: 30000 });
await page.screenshot({ path: `${out}/exposure-page.png`, fullPage: true });
await page.emulateMedia({ media: "print" });
await page.screenshot({ path: `${out}/exposure-print.png`, fullPage: true });
await page.pdf({ path: `${out}/exposure-report.pdf`, format: "A4", printBackground: true });
await browser.close();
console.log("saved", out);
