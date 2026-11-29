// Extension E2E: loads the TEST build (dist-test) into Chromium. A local server provides fixture pages and a mock
// CyberShield API that records exactly what the extension sends, so we can assert what never leaves the browser.
import { chromium, expect, test, type BrowserContext, type Worker } from "@playwright/test";
import { createServer, type Server } from "node:http";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const EXT = path.resolve(__dirname, "../../dist-test");
const FIX = path.resolve(__dirname, "../fixtures");
const SECRET = "ghp_" + "Zq9".repeat(12);
const TW_ID = "A123456789"; // passes the checksum; synthetic
let server: Server;
let port = 0;
const received: { url: string; body: string }[] = [];
let context: BrowserContext;
let sw: Worker;

test.beforeAll(async () => {
  server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      received.push({ url: req.url ?? "", body });
      if (req.url === "/api/browser/pair") {
        const ok = JSON.parse(body || "{}").code === "ABCD-EFGH";
        res.writeHead(ok ? 201 : 401, { "Content-Type": "application/json" });
        return res.end(
          ok
            ? '{"token":"csdt_paired_token_for_test","expires_at":"2027-03-01T00:00:00+00:00","device_name":"E2E 筆電","company":"示範企業"}'
            : '{"detail":"綁定碼無效或已過期，請在 Dashboard 重新產生"}',
        );
      }
      if (req.url === "/api/browser/events") {
        res.writeHead(201, { "Content-Type": "application/json" });
        return res.end('{"analysis_id":"mock","accepted":1}');
      }
      const file = (req.url ?? "/").split("?")[0].replace(/^\//, "") || "benign.html";
      let content: Buffer;
      try {
        content = readFileSync(path.join(FIX, path.basename(file)));
      } catch {
        res.writeHead(404).end();
        return;
      }
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(content);
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  port = (server.address() as { port: number }).port;
  context = await chromium.launchPersistentContext(mkdtempSync(path.join(tmpdir(), "cs-ext-")), {
    channel: "chromium",
    headless: true,
    args: [
      `--disable-extensions-except=${EXT}`,
      `--load-extension=${EXT}`,
      "--host-resolver-rules=MAP *.example 127.0.0.1",
    ],
  });
  sw = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
});

test.afterAll(async () => {
  await context?.close();
  server?.close();
});

async function configure(settings: Record<string, unknown>) {
  await sw.evaluate(async (s) => {
    const cur = (await chrome.storage.local.get("settings")).settings ?? {};
    await chrome.storage.local.set({ settings: { ...cur, ...s } });
    await (globalThis as unknown as { __csRegister: () => Promise<void> }).__csRegister();
  }, settings);
}

const MODULES = { scamlens: true, privacy_shield: true, web_agent_shield: true, supply_chain: true, extension_guardian: false };

test("manifest requests no host permissions by default (production build)", async () => {
  const prod = JSON.parse(readFileSync(path.resolve(__dirname, "../../dist/manifest.json"), "utf8"));
  expect(prod.host_permissions).toBeUndefined();
  expect(prod.permissions.sort()).toEqual(["activeTab", "scripting", "storage"]);
  expect(prod.optional_permissions).toEqual(["management"]);
  expect(prod.content_scripts).toBeUndefined();
  // Chrome Web Store: least privilege applies to optional permissions too -> no broad host patterns at all
  for (const p of prod.optional_host_permissions) expect(p).not.toMatch(/^(\*|https?):\/\/\*\//);
  expect(prod.optional_host_permissions).not.toContain("<all_urls>");
});

test("ScamLens flags a synthetic phishing page with explainable findings", async () => {
  await configure({ modules: MODULES });
  const page = await context.newPage();
  await page.goto(`http://login-portal.example:${port}/phish.html`);
  const result = await sw.evaluate(async (url) => {
    const [tab] = await chrome.tabs.query({ url: url + "*" });
    return (globalThis as unknown as { __csAnalyzeTab: (id: number) => Promise<{ level: string; site: string; findings: { rule_id: string }[] }> }).__csAnalyzeTab(tab.id!);
  }, `http://login-portal.example:${port}/phish.html`);
  const ids = result.findings.map((f) => f.rule_id);
  expect(result.level).toBe("high");
  expect(result.site).toBe("login-portal.example");
  expect(ids).toEqual(
    expect.arrayContaining(["PAGE-PASSWORD-NO-TLS", "PAGE-BRAND-LOGIN", "PAGE-FORM-CROSS-DOMAIN", "MSG-URGENCY", "AGENT-INJECTION", "AGENT-HIDDEN-TEXT"]),
  );
  await page.close();
});

test("ScamLens does not flag a benign page", async () => {
  const page = await context.newPage();
  await page.goto(`http://intranet.example:${port}/benign.html`);
  const result = await sw.evaluate(async (url) => {
    const [tab] = await chrome.tabs.query({ url: url + "*" });
    return (globalThis as unknown as { __csAnalyzeTab: (id: number) => Promise<{ findings: { rule_id: string; severity: string }[] }> }).__csAnalyzeTab(tab.id!);
  }, `http://intranet.example:${port}/benign.html`);
  expect(result.findings.filter((f) => f.severity === "high")).toEqual([]);
  await page.close();
});

test("report sends only module, registered domain, rule IDs and short hints", async () => {
  received.length = 0;
  await configure({ apiBase: `http://127.0.0.1:${port}`, deviceToken: "csdt_test-token" });
  const r = await sw.evaluate(async () => {
    const g = globalThis as unknown as {
      __csReport: (e: unknown) => Promise<{ ok: boolean }>;
      __csBuildEvent: (m: string, s: string, f: { rule_id: string; detail?: string }[]) => unknown;
    };
    return g.__csReport(g.__csBuildEvent("scamlens", "login-portal.example", [{ rule_id: "PAGE-BRAND-LOGIN", detail: "brand=Microsoft" }]));
  });
  expect(r.ok).toBe(true);
  const sent = received.find((x) => x.url === "/api/browser/events");
  const body = JSON.parse(sent!.body);
  expect(Object.keys(body).sort()).toEqual(["client_version", "counts", "findings", "module", "site"]);
  expect(body.site).toBe("login-portal.example");
  expect(sent!.body).not.toContain("phish.html");
});

test("AI Privacy Shield warns locally, masks on request, and never sends the typed secret anywhere", async () => {
  received.length = 0;
  await configure({ modules: MODULES, autoReport: true, apiBase: `http://127.0.0.1:${port}`, deviceToken: "csdt_test-token" });
  const allRequests: string[] = [];
  context.on("request", (req) => allRequests.push(req.url() + " " + (req.postData() ?? "")));
  const page = await context.newPage();
  await page.goto(`http://127.0.0.1:${port}/fake-ai.html`);
  await expect(page.locator("html")).toHaveAttribute("data-cybershield-privacy", "active");
  await page.locator("#prompt").fill(`幫我除錯：token=${SECRET}，客戶身分證 ${TW_ID}`);
  const bannerHost = page.locator("cybershield-privacy");
  await expect(bannerHost).toHaveAttribute("data-cs-summary", /身分證字號 ×1/);
  await page.getByRole("button", { name: "遮罩敏感資料" }).click();
  const value = await page.locator("#prompt").inputValue();
  expect(value).not.toContain(SECRET);
  expect(value).not.toContain(TW_ID);
  expect(value).toContain("[已遮罩:身分證字號]");
  await expect.poll(() => received.filter((x) => x.url === "/api/browser/events").length).toBe(1);
  const event = JSON.parse(received.find((x) => x.url === "/api/browser/events")!.body);
  expect(event.module).toBe("privacy_shield");
  expect(event.findings.map((f: { rule_id: string }) => f.rule_id).sort()).toEqual(["PRIV-PII", "PRIV-SECRET"]);
  expect(event.counts.tw_national_id).toBe(1);
  // the user now sends the masked prompt through the (fake) AI site
  await page.locator("#send").click();
  await expect.poll(() => received.some((x) => x.url === "/fake-ai/send")).toBe(true);
  for (const r of [...allRequests, ...received.map((x) => x.url + " " + x.body)]) {
    expect(r).not.toContain(SECRET);
    expect(r).not.toContain(TW_ID);
  }
  await page.close();
});

test("popup renders module controls", async () => {
  const id = sw.url().split("/")[2];
  const page = await context.newPage();
  await page.goto(`chrome-extension://${id}/popup.html`);
  await expect(page.getByRole("button", { name: "ScamLens：分析此頁" })).toBeVisible();
  await page.goto(`chrome-extension://${id}/options.html`);
  await expect(page.getByText("AI Privacy Shield：在 AI 網站輸入時偵測金鑰與個資")).toBeVisible();
  await page.close();
});

test("pairing code connects the extension without copying a long token (K7)", async () => {
  const id = sw.url().split("/")[2];
  const page = await context.newPage();
  await page.goto(`chrome-extension://${id}/options.html`);
  await page.getByLabel("API 網址").fill(`http://127.0.0.1:${port}`);
  await page.getByLabel("綁定碼").fill("WRON-GCOD");
  await page.getByRole("button", { name: "用綁定碼連線" }).click();
  await expect(page.locator("#pair-msg")).toContainText("綁定碼無效");
  await page.getByLabel("綁定碼").fill("ABCD-EFGH");
  await page.getByRole("button", { name: "用綁定碼連線" }).click();
  await expect(page.locator("#pair-msg")).toContainText("已連線到「示範企業」");
  const stored = (await sw.evaluate(async () => (await chrome.storage.local.get("settings")).settings)) as { deviceToken: string };
  expect(stored.deviceToken).toBe("csdt_paired_token_for_test");
  expect(received.some((r) => r.url === "/api/browser/pair" && r.body.includes("ABCD-EFGH"))).toBe(true);
  await page.close();
});
