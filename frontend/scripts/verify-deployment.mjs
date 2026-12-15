// Deployment-level regression for the built SPA behind its real server (nginx container or vite preview).
// Logs in once as the seeded demo owner, reads pages, then logs out; it changes no business data.
//   CS_DEMO_PASSWORD=<.env value> node scripts/verify-deployment.mjs http://127.0.0.1:3200 [owner@demo-a.test]
import { chromium, request as pwRequest } from "@playwright/test";
import { SECURITY_HEADERS } from "../security-headers.mjs";

const [base, email = "owner@demo-a.test"] = process.argv.slice(2);
const password = process.env.CS_DEMO_PASSWORD;
if (!base || !password)
  throw new Error("usage: CS_DEMO_PASSWORD=... node scripts/verify-deployment.mjs <base> [email]");
const results = [];
const check = (name, ok, detail = "") => {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  — " + detail : ""}`);
};
const hdrOk = (h) => Object.entries(SECURITY_HEADERS).every(([k, v]) => h[k.toLowerCase()] === v);

// 1. deep links and refresh: every client route is served index.html with the security headers
const anon = await pwRequest.newContext({ baseURL: base });
for (const p of [
  "/",
  "/login",
  "/findings/00000000-0000-0000-0000-000000000000",
  "/events/x",
  "/audit/skill?source=github&repo=a/b",
  "/no/such/page",
]) {
  const r = await anon.get(p);
  const body = await r.text();
  check(
    `deep link ${p} → 200 SPA shell + headers`,
    r.status() === 200 && body.includes('id="root"') && hdrOk(r.headers()),
    `status ${r.status()}`,
  );
}
// 2. API through the same-origin proxy, unauthenticated
const me0 = await anon.get("/api/auth/me");
check("/api/auth/me without session → 401", me0.status() === 401, `status ${me0.status()}`);
// 3. CORS: a foreign Origin gets no CORS grant
const cors = await anon.fetch("/api/auth/me", {
  method: "OPTIONS",
  headers: { Origin: "https://evil.example", "Access-Control-Request-Method": "GET" },
});
check(
  "no CORS grant for a foreign Origin",
  !cors.headers()["access-control-allow-origin"] && !cors.headers()["access-control-allow-credentials"],
  `status ${cors.status()}`,
);
// 4. oversize upload is refused before reaching the API (nginx client_max_body_size 11m)
const big = await anon.post("/api/auth/login", {
  data: "x".repeat(12 * 1024 * 1024),
  headers: { "content-type": "application/json" },
});
check("12 MB request body → 413", big.status() === 413, `status ${big.status()}`);

// 5. browser: login, cookies, session, CSRF, CSP, logout
const browser = await chromium.launch();
const ctx = await browser.newContext({ locale: "zh-TW" });
const page = await ctx.newPage();
const cspErrors = [];
page.on(
  "console",
  (m) => m.type() === "error" && /Content Security Policy/i.test(m.text()) && cspErrors.push(m.text()),
);
await page.goto(base + "/findings");
await page.waitForURL("**/login");
check("protected page without session redirects to /login", page.url().endsWith("/login"));
await page.getByLabel("電子郵件").fill(email);
await page.getByLabel("密碼").fill(password);
await page.getByRole("button", { name: "登入" }).click();
await page.waitForURL((u) => !u.pathname.startsWith("/login"), { timeout: 15000 });
const cookies = await ctx.cookies();
const sess = cookies.find((c) => c.name === "cs_session");
const csrf = cookies.find((c) => c.name === "cs_csrf");
check("session cookie HttpOnly + SameSite=Lax", !!sess && sess.httpOnly && sess.sameSite === "Lax");
check(
  "CSRF cookie readable by the page (double submit) + SameSite=Lax",
  !!csrf && !csrf.httpOnly && csrf.sameSite === "Lax",
);
await page.goto(base + "/findings");
await page.reload();
// the SPA re-checks the session with /api/auth/me after a hard reload; wait for the page heading
const heading = await page
  .locator("main h1")
  .first()
  .waitFor({ timeout: 15000 })
  .then(() => true)
  .catch(() => false);
check("refresh on /findings keeps the session", new URL(page.url()).pathname === "/findings" && heading, page.url());
const noCsrf = await page.request.post(base + "/api/auth/logout");
check("state-changing request without CSRF header → 403", noCsrf.status() === 403, `status ${noCsrf.status()}`);
const badId = await page.request.get(base + "/api/findings/00000000-0000-0000-0000-000000000000");
check(
  "unknown record → API 404 (JSON)",
  badId.status() === 404 && (badId.headers()["content-type"] ?? "").includes("json"),
  `status ${badId.status()}`,
);
await page.goto(base + "/no/such/page");
check("unknown route renders the zh-TW not-found page", await page.getByText("找不到這個頁面").isVisible());
check("no CSP violations during normal use", cspErrors.length === 0, cspErrors[0] ?? "");
await page.goto(base + "/");
await page.getByRole("button", { name: "登出" }).click();
await page.waitForURL("**/login");
const me1 = await page.request.get(base + "/api/auth/me");
check("after logout the session is revoked", me1.status() === 401, `status ${me1.status()}`);
await browser.close();

const failed = results.filter((r) => !r.ok).length;
console.log(`\n${results.length - failed}/${results.length} passed`);
process.exit(failed ? 1 : 0);
