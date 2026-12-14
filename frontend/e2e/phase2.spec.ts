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

test("admin issues a device token; an extension event with it appears as a needs-confirmation finding", async ({
  page,
  request,
}) => {
  await login(page);
  await page.getByRole("link", { name: "設定", exact: true }).click();
  const box = page.getByTestId("device-tokens");
  // pairing code is the default path (K7)
  await box.getByLabel("這台電腦的名稱").fill("E2E 綁定");
  await box.getByRole("button", { name: "產生綁定碼" }).click();
  await expect(box.getByTestId("pairing-code")).toContainText(/[A-Z0-9]{4}-[A-Z0-9]{4}/);
  // the long token remains available under "advanced"
  await box.getByText("進階：直接建立權杖").click();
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
  expect((await request.get(`${API}/api/findings`, { headers: { Authorization: `Bearer ${token}` } })).status()).toBe(
    401,
  );

  const { analysis_id } = await r.json();
  await page.goto(`/analyses/${analysis_id}`);
  const row = page.getByTestId("finding-row").filter({ hasText: "[瀏覽器] 非官方網域上的品牌登入頁" });
  await expect(row).toBeVisible();
  await expect(row).toContainText("待確認");
  await expect(row).toContainText("瀏覽器擴充功能");
});

test("GitHub hand-off from the extension shows download-and-upload guidance (no server-side fetch)", async ({
  page,
}) => {
  await login(page);
  await page.goto("/audit/skill?source=github&repo=example-org/example-skill");
  await expect(page.getByTestId("github-handoff")).toContainText("example-org/example-skill");
  await page.goto("/audit/skill?source=github&repo=%3Cscript%3E");
  await expect(page.getByTestId("github-handoff")).toHaveCount(0);
});

test("finding detail shows cited playbook; knowledge page abstains on unrelated questions", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "發現事項" }).click();
  await page.getByTestId("finding-row").filter({ hasText: "MSG-CREDENTIAL-REQUEST" }).first().getByRole("link").click();
  await expect(page.getByTestId("playbook-item").first()).toBeVisible({ timeout: 15_000 });
  await expect(page.getByTestId("playbook")).toContainText("未使用生成模型");

  await page.getByRole("link", { name: "事件知識庫" }).click();
  await page.getByLabel("問題").fill("勒索軟體加密了伺服器，第一步該做什麼");
  await page.getByLabel("勒索軟體").check();
  await page.getByRole("button", { name: "檢索建議" }).click();
  await expect(page.getByTestId("playbook-item").filter({ hasText: "immediately isolate them" })).toBeVisible();
  // Taiwan incident statistics for the mapped category (ADR-031)
  await expect(page.getByTestId("tw-incidents")).toContainText("「勒索」類事件共");
  await expect(page.getByTestId("tw-incident")).toHaveCount(3);

  await page.getByLabel("勒索軟體").uncheck();
  await page.getByLabel("問題").fill("公司午餐便當要訂哪一家");
  await page.getByRole("button", { name: "檢索建議" }).click();
  await expect(page.getByTestId("abstain")).toHaveCount(3);
});

test("Taiwan incident timeline lists, filters and links only to http(s) sources", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "事件知識庫" }).click();
  const tl = page.getByTestId("tw-timeline");
  await expect(tl.getByTestId("tw-total")).toContainText("符合 1550 起", { timeout: 15_000 });
  await expect(tl.getByTestId("tw-row")).toHaveCount(20);
  await tl.getByLabel("類別").selectOption("勒索");
  await tl.getByLabel("查證狀態").selectOption("當事方已證實");
  await expect(tl.getByTestId("tw-total")).not.toContainText("符合 1550 起");
  for (const row of await tl.getByTestId("tw-row").all()) await expect(row).toContainText("勒索｜");
  const hrefs = await tl.locator("a").evaluateAll((as) => as.map((a) => a.getAttribute("href")));
  expect(hrefs.length).toBeGreaterThan(0);
  expect(hrefs.every((h) => /^https?:\/\//.test(h ?? ""))).toBe(true);
  await tl.getByRole("button", { name: "下一頁" }).click();
  await expect(tl.getByTestId("tw-total")).toContainText("顯示第 21–");
});
