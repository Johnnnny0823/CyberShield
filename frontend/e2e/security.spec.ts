import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { CSP } from "../security-headers.mjs";

// K1 / ADR-046: the built SPA has no inline scripts, so the CSP allows only same-origin script files
// (no nonce, no 'unsafe-inline', no 'unsafe-eval', no 'strict-dynamic'). Inline scripts and handlers must not run.
test("CSP allows only same-origin scripts and blocks injected inline scripts", async ({ page, request }) => {
  const res = await request.get("/login");
  const h = res.headers();
  const csp = h["content-security-policy"] ?? "";
  expect(csp).toEqual(CSP);
  const scriptSrc = csp.split(";").find((d) => d.trim().startsWith("script-src")) ?? "";
  expect(scriptSrc.trim()).toEqual("script-src 'self'");
  expect(csp).toContain("object-src 'none'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(h["x-content-type-options"]).toBe("nosniff");
  expect(h["x-frame-options"]).toBe("DENY");
  expect(h["referrer-policy"]).toBe("no-referrer");
  expect(await res.text()).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/); // no inline <script> in the shell

  const violations: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error" && /Content Security Policy/i.test(m.text())) violations.push(m.text());
  });
  await page.goto("/login");
  await expect(page.getByRole("button", { name: "登入" })).toBeVisible(); // the app itself still renders and works
  await page.getByLabel("電子郵件").fill("x@example.test");
  await expect(page.getByLabel("電子郵件")).toHaveValue("x@example.test");
  // Typical HTML-injection XSS: an inline event handler and an injected inline <script>.
  await page.evaluate(() => {
    const d = document.createElement("div");
    d.innerHTML = '<img src="data:," onerror="window.__xss = true">';
    document.body.appendChild(d);
    const s = document.createElement("script");
    s.textContent = "window.__xss2 = true";
    document.body.appendChild(s);
  });
  await page.waitForTimeout(300);
  const flags = await page.evaluate(() => {
    const w = window as unknown as { __xss?: boolean; __xss2?: boolean };
    return [w.__xss === true, w.__xss2 === true];
  });
  expect(flags).toEqual([false, false]);
  expect(violations.length).toBeGreaterThan(0);
});

test("container nginx config takes its headers from the same source", () => {
  const nginx = readFileSync(new URL("../nginx.conf", import.meta.url), "utf8");
  // every location that serves the app includes the generated snippet (scripts/gen-nginx-headers.mjs)
  expect(nginx.match(/include \/etc\/nginx\/snippets\/security-headers\.conf;/g)?.length).toBe(2);
  expect(nginx).toContain("server_tokens off;");
});

test("first-run setup page is closed once an account exists", async ({ page }) => {
  await page.goto("/setup");
  await expect(page.getByText("系統已經初始化過了")).toBeVisible();
  await page.goto("/login");
  await expect(page.getByTestId("setup-hint")).toHaveCount(0);
});
