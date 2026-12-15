// Page-load baseline against an already-running CyberShield deployment (read-only: one login + GET pages).
// Medians of 5 cold-cache loads per route: TTFB, DOMContentLoaded, load, JS bytes, and the CSP script-src directive.
// Usage (from frontend/):  CS_DEMO_PASSWORD=... node scripts/bench_page_load.mjs http://127.0.0.1:3000 owner@demo-a.test out.json
// Write out.json outside the repo (e.g. D:\AI-Workspace\benchmarks); results are summarised in docs/ENGINEERING_MODERNIZATION.md.
import { writeFileSync } from "node:fs";
import { chromium } from "@playwright/test";
const [base, email, out] = process.argv.slice(2);
const ROUTES = ["/", "/findings", "/knowledge", "/scans", "/audit-log"];
const RUNS = 5;

const browser = await chromium.launch();
// one login, then reuse the session cookie in a fresh (cold-cache) context per measurement
const loginCtx = await browser.newContext();
const lp = await loginCtx.newPage();
await lp.goto(base + "/login");
const r = await lp.request.post(base + "/api/auth/login", { data: { email, password: process.env.CS_DEMO_PASSWORD } });
if (r.status() !== 200) throw new Error("login failed " + r.status());
const state = await loginCtx.storageState();
await loginCtx.close();

const measure = async (route, storageState) => {
  const ctx = await browser.newContext(storageState ? { storageState } : {});
  const page = await ctx.newPage();
  const resp = await page.goto(base + route, { waitUntil: "networkidle" });
  const m = await page.evaluate(() => {
    const n = performance.getEntriesByType("navigation")[0];
    const res = performance.getEntriesByType("resource");
    const js = res.filter((e) => e.initiatorType === "script" || e.name.endsWith(".js"));
    return {
      ttfb: n.responseStart - n.startTime,
      dcl: n.domContentLoadedEventEnd - n.startTime,
      load: n.loadEventEnd - n.startTime,
      jsBytes: js.reduce((s, e) => s + e.encodedBodySize, 0),
      jsFiles: js.length,
      requests: res.length + 1,
      htmlBytes: n.encodedBodySize,
    };
  });
  const csp = resp.headers()["content-security-policy"] ?? "";
  await ctx.close();
  const scriptSrc = (csp.split(";").find((d) => d.trim().startsWith("script-src")) ?? "")
    .trim()
    .replace(/'nonce-[^']+'/, "'nonce-…'");
  return { ...m, status: resp.status(), scriptSrc, finalPath: new URL(page.url()).pathname };
};

const results = {};
for (const route of ["/login", ...ROUTES]) {
  const runs = [];
  for (let i = 0; i < RUNS; i++) runs.push(await measure(route, route === "/login" ? null : state));
  const med = (k) => runs.map((x) => x[k]).sort((a, b) => a - b)[Math.floor(RUNS / 2)];
  results[route] = {
    median_ttfb_ms: +med("ttfb").toFixed(1),
    median_dcl_ms: +med("dcl").toFixed(1),
    median_load_ms: +med("load").toFixed(1),
    js_kb_compressed: +(runs[0].jsBytes / 1024).toFixed(1),
    js_files: runs[0].jsFiles,
    requests: runs[0].requests,
    status: runs[0].status,
    final_path: runs[0].finalPath,
    csp_script_src: runs[0].scriptSrc,
  };
  console.log(route, JSON.stringify(results[route]));
}
await browser.close();
writeFileSync(
  out,
  JSON.stringify(
    { base, runs_per_route: RUNS, cold_cache_per_run: true, measured_at: new Date().toISOString(), results },
    null,
    1,
  ),
);
