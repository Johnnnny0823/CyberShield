import { expect, test } from "@playwright/test";

// K1: per-request nonce CSP; inline scripts without the nonce must not run.
test("CSP uses a per-request nonce and blocks injected inline scripts", async ({ page, request }) => {
  const a = await request.get("/login");
  const b = await request.get("/login");
  const cspA = a.headers()["content-security-policy"] ?? "";
  const cspB = b.headers()["content-security-policy"] ?? "";
  const scriptSrc = cspA.split(";").find((d) => d.trim().startsWith("script-src")) ?? "";
  expect(scriptSrc).toContain("'nonce-");
  expect(scriptSrc).not.toContain("'unsafe-inline'");
  expect(cspA).toContain("object-src 'none'");
  expect(cspA).not.toEqual(cspB); // a fresh nonce for every response

  const violations: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error" && /Content Security Policy/i.test(m.text())) violations.push(m.text());
  });
  await page.goto("/login");
  await expect(page.getByRole("button", { name: "登入" })).toBeVisible(); // the app itself still hydrates and works
  await page.getByLabel("電子郵件").fill("x@example.test");
  await expect(page.getByLabel("電子郵件")).toHaveValue("x@example.test");
  // Typical HTML-injection XSS: an inline event handler. Blocked without 'unsafe-inline'.
  // (Scripts created through DOM APIs by already-trusted code are allowed by 'strict-dynamic' by design.)
  await page.evaluate(() => {
    const d = document.createElement("div");
    d.innerHTML = '<img src="data:," onerror="window.__xss = true">';
    document.body.appendChild(d);
  });
  await page.waitForTimeout(300);
  expect(await page.evaluate(() => (window as unknown as { __xss?: boolean }).__xss === true)).toBe(false);
  expect(violations.length).toBeGreaterThan(0);
});

test("first-run setup page is closed once an account exists", async ({ page }) => {
  await page.goto("/setup");
  await expect(page.getByText("系統已經初始化過了")).toBeVisible();
  await page.goto("/login");
  await expect(page.getByTestId("setup-hint")).toHaveCount(0);
});
