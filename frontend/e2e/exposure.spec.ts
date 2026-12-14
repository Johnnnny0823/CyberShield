import { expect, test, type Page } from "@playwright/test";
import { DEMO_PASSWORD } from "../playwright.config";

// ADR-045 + GOAL V3: authorize in-page, import an nmap report, and see that only a port reported "closed" is
// "verified fixed" while a filtered / unresponsive rescan stays "undetermined". Synthetic XML, documentation
// addresses (RFC 5737); nothing is scanned.
async function login(page: Page) {
  await page.goto("/login");
  await page.getByLabel("電子郵件").fill("owner@demo-a.test");
  await page.getByLabel("密碼").fill(DEMO_PASSWORD);
  await page.getByRole("button", { name: "登入" }).click();
  await expect(page.getByRole("heading", { name: "資安總覽" })).toBeVisible();
}

function nmap(ports: string, start: number): Buffer {
  return Buffer.from(`<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.99" start="${start}" startstr="synthetic">
<scaninfo type="connect" protocol="tcp" numservices="2" services="3389,8080"/>
<host><status state="up" reason="user-set"/><address addr="192.0.2.10" addrtype="ipv4"/><hostnames/>
<ports>${ports}</ports></host>
</nmaprun>`);
}
const open = (n: number, svc: string) =>
  `<port protocol="tcp" portid="${n}"><state state="open"/><service name="${svc}"/></port>`;
const st = (n: number, s: string) => `<port protocol="tcp" portid="${n}"><state state="${s}"/></port>`;

test("exposure import: authorize with preview, then only a closed port counts as verified fixed", async ({ page }) => {
  await login(page);
  const name = `E2E 對外主機 ${Date.now()}`;
  await page.getByRole("link", { name: "企業資產" }).click();
  await page.getByLabel("名稱").fill(name);
  await page.getByLabel("類型").selectOption("server");
  await page.getByRole("button", { name: "新增" }).click();
  const row = page.getByTestId("asset-row").filter({ hasText: name });
  await row.getByRole("button", { name: "記錄授權" }).click();
  await page.getByLabel("授權範圍說明（至少 5 個字）").fill("測試網段 192.0.2.0/28（合成資料）");
  await page.getByRole("button", { name: "檢視系統辨識結果" }).click();
  await expect(page.getByRole("status")).toContainText("192.0.2.0/28");
  await page.getByLabel(/我確認此資產為本企業所有/).check();
  await page.getByRole("button", { name: "確認授權" }).click();
  await expect(row).toContainText("可匯入：192.0.2.0/28");

  await page.getByRole("link", { name: "外部曝險改善" }).click();
  const asset = page.locator("main form select").first();
  await asset.selectOption({ label: name });
  const t0 = Math.floor(Date.now() / 1000);
  const upload = async (file: string, body: Buffer) => {
    // the format follows the file extension (.xml -> nmap)
    await page.locator("input[type=file]").setInputFiles({ name: file, mimeType: "text/xml", buffer: body });
    await expect(page.locator("#fmt")).toHaveValue("nmap_xml");
    await page.getByLabel("資料來源標記").selectOption("synthetic");
    await page.getByRole("button", { name: "匯入", exact: true }).click();
    await expect(page.locator(".notice").filter({ hasText: "已匯入" })).toBeVisible();
  };
  await upload("before.xml", nmap(open(3389, "ms-wbt-server") + open(8080, "http-proxy"), t0));
  // rescan: 3389 refused (closed), 8080 no response (filtered)
  await upload("after.xml", nmap(st(3389, "closed") + st(8080, "filtered"), t0 + 60));

  const report = page.locator("section.report");
  await expect(report.getByRole("heading", { name: /外部曝險改善報告/ })).toBeVisible();
  const fixed = report.locator("h3", { hasText: "已驗證修補" }).locator("xpath=following-sibling::*[2]");
  await expect(fixed).toContainText("3389");
  await expect(fixed).not.toContainText("8080");
  const undetermined = report.locator("h3", { hasText: "無法判定" }).locator("xpath=following-sibling::*[2]");
  await expect(undetermined).toContainText("8080");
  await expect(undetermined).toContainText("closed");
  await expect(report).toContainText("不代表底層弱點已修補");
});

test("imported vendor text is shown as text: markup and spreadsheet formulas are not executed", async ({ page }) => {
  await login(page);
  const name = `E2E 廠商清單 ${Date.now()}`;
  await page.getByRole("link", { name: "企業資產" }).click();
  await page.getByLabel("名稱").fill(name);
  await page.getByLabel("類型").selectOption("server");
  await page.getByRole("button", { name: "新增" }).click();
  const row = page.getByTestId("asset-row").filter({ hasText: name });
  await row.getByRole("button", { name: "記錄授權" }).click();
  await page.getByLabel("授權範圍說明（至少 5 個字）").fill("測試網段 198.51.100.0/28（合成資料）");
  await page.getByRole("button", { name: "檢視系統辨識結果" }).click();
  await page.getByLabel(/我確認此資產為本企業所有/).check();
  await page.getByRole("button", { name: "確認授權" }).click();
  await expect(row).toContainText("可匯入");

  await page.getByRole("link", { name: "外部曝險改善" }).click();
  await page.locator("main form select").first().selectOption({ label: name });
  const csv =
    "弱點名稱,IP/URL,Portname,風險等級,修補建議\n" +
    '"<img src=x onerror=""window.__pwned=1"">標記測試",198.51.100.3,443,高,"=HYPERLINK(""http://example.invalid"")"\n';
  await page
    .locator("input[type=file]")
    .setInputFiles({ name: "vendor.csv", mimeType: "text/csv", buffer: Buffer.from(csv) });
  await expect(page.locator("#fmt")).toHaveValue("vuln_table");
  await page.getByLabel("報告來源（廠商或工具名稱）").fill("合成廠商");
  await page.getByLabel("資料來源標記").selectOption("synthetic");
  await page.getByRole("button", { name: "匯入", exact: true }).click();
  await expect(page.locator(".notice").filter({ hasText: "已匯入 1 項" })).toBeVisible();
  const report = page.locator("section.report");
  await expect(report).toContainText("<img src=x");
  await expect(report).toContainText("=HYPERLINK(");
  expect(await page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned)).toBeUndefined();
  expect(await report.locator("img").count()).toBe(0);
});
