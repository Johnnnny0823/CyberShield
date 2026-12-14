import { createHmac } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { DEMO_PASSWORD } from "../playwright.config";

// ADR-033: invitation link → member sets own password → enables two-step verification → logs in with it.

function base32(s: string): Buffer {
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of s.replace(/[\s=]/g, "").toUpperCase()) bits += alpha.indexOf(c).toString(2).padStart(5, "0");
  const out = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}

function totp(secretB32: string): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30)));
  const mac = createHmac("sha1", base32(secretB32)).update(counter).digest();
  const o = mac[mac.length - 1] & 0x0f;
  return String((mac.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

async function login(page: Page, email: string, password: string) {
  await page.goto("/login");
  await page.getByLabel("電子郵件").fill(email);
  await page.getByLabel("密碼").fill(password);
  await page.getByRole("button", { name: "登入" }).click();
}

test("owner invites a member who sets their own password, enables two-step verification and signs in with it", async ({
  page,
  browser,
}) => {
  test.setTimeout(90_000);
  const email = `member-${Date.now()}@demo-a.test`;
  await login(page, "owner@demo-a.test", DEMO_PASSWORD);
  await expect(page.getByRole("heading", { name: "資安總覽" })).toBeVisible();
  await page.getByRole("link", { name: "成員與邀請" }).click();
  await page.getByLabel("電子郵件").fill(email);
  await page.getByLabel("角色").selectOption("analyst");
  await page.getByRole("button", { name: "建立邀請連結" }).click();
  const link = await page.getByLabel("一次性連結").inputValue();
  expect(link).toContain("/account/accept#token=");
  await expect(page.getByTestId("invites-table")).toContainText(email);

  // the invited person, in a separate browser profile
  const ctx = await browser.newContext({ locale: "zh-TW" });
  const p2 = await ctx.newPage();
  await p2.goto(link);
  await expect(p2.getByTestId("accept-form")).toContainText("分析人員");
  expect(p2.url()).not.toContain("token="); // removed from the address bar after reading
  await p2.getByLabel("設定密碼").fill("short");
  await expect(p2.getByTestId("pw-count").first()).toContainText("5 / 15");
  await expect(p2.getByRole("button", { name: "加入" })).toBeDisabled();
  const password = "我家的貓每天早上七點準時叫我起床";
  await p2.getByLabel("設定密碼").fill(password);
  await p2.getByLabel("再輸入一次").fill(password);
  await p2.getByRole("button", { name: "加入" }).click();
  await expect(p2.getByTestId("accept-done")).toBeVisible();

  // the same link cannot be used again
  const p3 = await ctx.newPage();
  await p3.goto(link);
  await expect(p3.locator(".form-error")).toContainText("連結無效");

  // sign in and turn on two-step verification
  await login(p2, email, password);
  await expect(p2.getByRole("heading", { name: "資安總覽" })).toBeVisible();
  await p2.getByRole("link", { name: "我的帳號" }).first().click();
  await expect(p2.getByTestId("mfa-badge")).toHaveText("未啟用");
  await p2.getByRole("button", { name: "開始設定" }).click();
  await p2.getByLabel("為了安全，請再輸入一次目前的密碼").fill(password);
  await p2.getByRole("button", { name: "下一步" }).click();
  await expect(p2.getByTestId("mfa-qr")).toBeVisible();
  const secret = (await p2.getByTestId("mfa-secret").textContent())!.replace(/\s/g, "");
  await p2.getByLabel("驗證碼").fill(totp(secret));
  await p2.getByRole("button", { name: "啟用" }).click();
  await expect(p2.getByTestId("recovery-codes")).toBeVisible();
  const codes = await p2.getByTestId("recovery-codes").locator("code").allTextContents();
  expect(codes).toHaveLength(10);
  await expect(p2.getByRole("button", { name: "完成" })).toBeDisabled();
  await p2.getByLabel("我已經把備用碼存在安全的地方").check();
  await p2.getByRole("button", { name: "完成" }).click();
  await expect(p2.getByTestId("mfa-badge")).toHaveText("已啟用");
  // with two-step verification on, a password needs only 8 characters (ADR-034)
  await expect(p2.getByTestId("change-password").getByTestId("pw-count")).toContainText("/ 8 字元");

  // password alone is no longer enough; a recovery code completes the login (avoids waiting for the next TOTP step)
  await p2.getByRole("button", { name: "登出" }).click();
  await login(p2, email, password);
  await expect(p2.getByTestId("mfa-step")).toBeVisible();
  await p2.getByRole("button", { name: "手機不在身邊？改用備用碼" }).click();
  await p2.getByLabel("備用碼").fill(codes[0]);
  await p2.getByRole("button", { name: "驗證並登入" }).click();
  await expect(p2.getByRole("heading", { name: "資安總覽" })).toBeVisible();
  await ctx.close();

  // the owner sees the member with two-step verification on, and readable audit entries
  await page.reload();
  await expect(page.getByTestId("members-table").locator("tr", { hasText: email })).toContainText("已啟用");
  await page.getByRole("link", { name: "稽核紀錄" }).click();
  await page.getByRole("button", { name: "成員" }).click();
  await expect(page.getByTestId("audit-row").filter({ hasText: "邀請成員" }).first()).toBeVisible();
  await expect(page.getByTestId("audit-row").filter({ hasText: "成員接受邀請" }).first()).toBeVisible();
});
