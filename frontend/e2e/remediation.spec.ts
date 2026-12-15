import { expect, test, type Page } from "@playwright/test";
import { DEMO_PASSWORD } from "../playwright.config";

// ADR-037: a finding becomes an improvement task; finishing needs verification, not a checkbox.
async function login(page: Page) {
  await page.goto("/login");
  await page.getByLabel("電子郵件").fill("owner@demo-a.test");
  await page.getByLabel("密碼").fill(DEMO_PASSWORD);
  await page.getByRole("button", { name: "登入" }).click();
  await expect(page.getByRole("heading", { name: "資安總覽" })).toBeVisible();
}

test("remediation task: assign, tick steps, submit, and the submitter cannot verify their own fix", async ({
  page,
}) => {
  await login(page);
  // analyse a fresh synthetic message so the test does not depend on (or close) seeded findings
  await page.getByRole("link", { name: "訊息 / URL 檢查" }).click();
  await page
    .locator("textarea")
    .first()
    .fill(`【微軟】您的帳號異常 ${Date.now()}，請立即點擊 https://secure-login-microsoft.example/verify 輸入密碼`);
  await page.getByLabel("資料來源", { exact: true }).selectOption("synthetic");
  await page.getByRole("button", { name: "開始分析" }).click();
  await page.getByRole("link", { name: "要求提供帳密或敏感資料" }).first().click();

  const card = page.getByTestId("remediation");
  await expect(card).toContainText("完成後需要經過驗證");
  // "remediated" is not a choice in the manual status selector
  await expect(page.locator("#status option[value=remediated]")).toHaveCount(0);

  // assign to the signed-in owner explicitly (other tests may add members that sort first)
  const ownerOption = card.getByLabel("負責人").locator("option", { hasText: "示範企業 A" }).first();
  await card.getByLabel("負責人").selectOption(await ownerOption.getAttribute("value"));
  await card.getByRole("button", { name: "建立改善任務" }).click();
  await expect(card.getByTestId("task-status")).toHaveText("待處理");
  await expect(card).toContainText("另一位管理者確認");

  for (const box of await card.getByTestId("task-steps").getByRole("checkbox").all()) await box.check();
  await expect(card.getByTestId("task-status")).toHaveText("待處理"); // ticking steps is not verification
  await card.getByRole("button", { name: "提交處置說明" }).click();
  await card.getByLabel("做了哪些處置？").fill("已刪除郵件並提醒同仁不要點擊");
  await card.getByRole("button", { name: "送出" }).click();
  await expect(card.getByTestId("task-status")).toHaveText("已提交修補，待驗證");

  await card.getByRole("button", { name: "確認處置" }).click();
  await card.getByLabel("你如何確認處置已完成？").fill("我自己確認");
  await card.getByRole("button", { name: "送出" }).click();
  // demo company A has a single admin: self-confirmation needs a cooling-off period first
  await expect(card.getByRole("alert")).toContainText("等待 3 天");
  await expect(card.getByTestId("task-status")).toHaveText("已提交修補，待驗證");

  await page.getByRole("link", { name: "改善任務" }).click();
  const row = page.getByTestId("task-row").filter({ hasText: "要求提供帳密或敏感資料" }).first();
  await expect(row).toContainText("已提交修補，待驗證");
  await expect(row).toContainText("第二人確認");
});

test("simple mode turns a whole risk group into improvement tasks in one click (ADR-041)", async ({ page }) => {
  await login(page);
  const group = page
    .getByTestId("risk-group")
    .filter({ has: page.getByTestId("group-create-tasks") })
    .first();
  const title = (await group.locator("h2").textContent()) ?? "";
  await group.getByTestId("group-create-tasks").click();
  const same = page.getByTestId("risk-group").filter({ hasText: title });
  await expect(same.getByRole("status")).toContainText("已建立");
  await expect(same).toContainText("每一項都已建立改善任務");
  await expect(same.getByTestId("group-create-tasks")).toHaveCount(0);
});
