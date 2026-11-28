import { expect, test, type Page } from "@playwright/test";
import { DEMO_PASSWORD } from "../playwright.config";

const API = process.env.CS_E2E_API_URL ?? "http://127.0.0.1:8010";

async function login(page: Page) {
  await page.goto("/login");
  await page.getByLabel("電子郵件").fill("owner@demo-c.test");
  await page.getByLabel("密碼").fill(DEMO_PASSWORD);
  await page.getByRole("button", { name: "登入" }).click();
  await expect(page.getByRole("heading", { name: "資安總覽" })).toBeVisible();
}

test("admin issues a device token; an extension event with it appears as a needs-confirmation finding", async ({ page, request }) => {
  await login(page);
  await page.getByRole("link", { name: "設定" }).click();
  const box = page.getByTestId("device-tokens");
  await box.getByLabel("裝置名稱").fill("E2E Chrome");
  await box.getByRole("button", { name: "建立權杖" }).click();
  const token = (await page.getByTestId("new-token").locator("pre").textContent())!.trim();
  expect(token.startsWith("csdt_")).toBe(true);

  const r = await request.post(`${API}/api/browser/events`, {
    headers: { Authorization: `Bearer ${token}` },
    data: {
      module: "scamlens",
      site: "secure-login-microsoft.example",
      findings: [{ rule_id: "PAGE-BRAND-LOGIN", detail: "brand=Microsoft" }],
      client_version: "0.1.0",
    },
  });
  expect(r.status()).toBe(201);
  // the token cannot read anything
  expect((await request.get(`${API}/api/findings`, { headers: { Authorization: `Bearer ${token}` } })).status()).toBe(401);

  await page.getByRole("link", { name: "發現事項" }).click();
  const row = page.getByTestId("finding-row").filter({ hasText: "[瀏覽器] 非官方網域上的品牌登入頁" });
  await expect(row).toBeVisible();
  await expect(row).toContainText("待確認");
  await expect(row).toContainText("瀏覽器擴充功能");
});

test("GitHub hand-off from the extension shows download-and-upload guidance (no server-side fetch)", async ({ page }) => {
  await login(page);
  await page.goto("/audit/skill?source=github&repo=example-org/example-skill");
  await expect(page.getByTestId("github-handoff")).toContainText("example-org/example-skill");
  await page.goto("/audit/skill?source=github&repo=%3Cscript%3E");
  await expect(page.getByTestId("github-handoff")).toHaveCount(0);
});
