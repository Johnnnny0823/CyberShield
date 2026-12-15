// Targeted security maintenance (2026-11-30): browser-level reproductions for the audit leads in
// docs/SECURITY_FINDINGS.md. Everything is local: a loopback mock API, synthetic *.example pages resolved to
// 127.0.0.1, the fake AI page and dummy tokens. "Compromised content script" is simulated by evaluating code in the
// extension's isolated world through CDP — the same context a renderer exploit on a granted AI site would control.
import { chromium, expect, test, type BrowserContext, type Page, type Worker } from "@playwright/test";
import { createHash } from "node:crypto";
import { createServer, type Server } from "node:http";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIX = path.resolve(__dirname, "../fixtures");
const EXT = path.resolve(__dirname, "../../dist-test");
const TOKEN = "csdt_security_test";
const DOMAINS = ["blocked-site.example", "listed-only.example"];
const SHA = createHash("sha256").update(DOMAINS.join("\n")).digest("hex");
const MODULES = {
  scamlens: true,
  privacy_shield: true,
  web_agent_shield: false,
  supply_chain: true,
  extension_guardian: false,
};

let server: Server;
let port = 0;
let mode: "ok" | "hold304" = "ok";
let release: (() => void) | null = null;
const received: { url: string; host: string; auth: string; body: string }[] = [];
let context: BrowserContext;
let sw: Worker;

test.describe.configure({ mode: "default" }); // independent tests; a failure restarts the worker

test.beforeAll(async () => {
  server = createServer(async (req, res) => {
    let body = "";
    for await (const c of req) body += c;
    received.push({ url: req.url ?? "", host: req.headers.host ?? "", auth: req.headers.authorization ?? "", body });
    if (req.url?.startsWith("/redir/")) {
      // a hostile or misconfigured server bouncing the credentialed request to another origin
      return void res.writeHead(302, { Location: `http://other.example:${port}/stolen` }).end();
    }
    if (req.url === "/api/browser/events")
      return void res.writeHead(201, { "Content-Type": "application/json" }).end("{}");
    if (req.url === "/api/browser/intel-bundle") {
      if (mode === "hold304") {
        await new Promise<void>((r) => (release = r));
        return void res.writeHead(304).end();
      }
      const b = JSON.stringify({
        feed: "tw165",
        title: "t",
        source_url: "s",
        license: "l",
        retrieved_at: new Date().toISOString(),
        latest_period: "11510",
        max_age_days: 45,
        count: DOMAINS.length,
        sha256: SHA,
        domains: DOMAINS,
      });
      return void res.writeHead(200, { "Content-Type": "application/json", ETag: `"${SHA}"` }).end(b);
    }
    const file = (req.url ?? "/").split("?")[0].replace(/^\//, "");
    let content: Buffer;
    try {
      content = readFileSync(path.join(FIX, path.basename(file)));
    } catch {
      return void res.writeHead(404).end();
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(content);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  port = (server.address() as { port: number }).port;
  context = await chromium.launchPersistentContext(mkdtempSync(path.join(tmpdir(), "cs-sec-")), {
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

async function configure(s: Record<string, unknown>) {
  await sw.evaluate(async (s) => {
    const cur = (await chrome.storage.local.get("settings")).settings ?? {};
    await chrome.storage.local.set({ settings: { ...cur, ...s } });
    await (globalThis as unknown as { __csRegister: () => Promise<void> }).__csRegister();
  }, s);
}

const api = () => `http://127.0.0.1:${port}`;
const events = () => received.filter((x) => x.url.endsWith("/api/browser/events"));

/** Open the fake AI page and return a function that evaluates code in CyberShield's content-script isolated world. */
async function aiPageWithContentScript(): Promise<{ page: Page; inCS: (expr: string) => Promise<unknown> }> {
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  const worlds: { id: number; name: string; auxData?: { type?: string } }[] = [];
  cdp.on("Runtime.executionContextCreated", (e) => worlds.push(e.context));
  await cdp.send("Runtime.enable");
  await page.goto(`${api()}/fake-ai.html`);
  await expect(page.locator("html")).toHaveAttribute("data-cybershield-privacy", "active");
  const inCS = async (expr: string) => {
    const w = worlds.filter((c) => c.auxData?.type === "isolated" && c.name.includes("CyberShield")).pop();
    if (!w) throw new Error("content-script world not found");
    const r = await cdp.send("Runtime.evaluate", {
      expression: expr,
      contextId: w.id,
      awaitPromise: true,
      returnByValue: true,
    });
    return r.result.value;
  };
  return { page, inCS };
}

test("SF-1: a content-script sender cannot use popup/options-only messages", async () => {
  await configure({ modules: MODULES, autoReport: false, apiBase: api(), deviceToken: TOKEN, intelBlock: false });
  const victim = await context.newPage();
  await victim.goto(`http://bank-a.example:${port}/benign.html`);
  const tabId = await sw.evaluate(async (url) => {
    const [tab] = await chrome.tabs.query({ url: url + "*" });
    await (globalThis as unknown as { __csAnalyzeTab: (id: number) => Promise<unknown> }).__csAnalyzeTab(tab.id!);
    return tab.id!;
  }, `http://bank-a.example:${port}/benign.html`);
  const { page, inCS } = await aiPageWithContentScript();
  received.length = 0;
  const report = (await inCS(`chrome.runtime.sendMessage({ type: "report-tab", tabId: ${tabId} })`)) as {
    ok?: boolean;
    error?: string;
  };
  const analyze = (await inCS(`chrome.runtime.sendMessage({ type: "analyze-active-tab" })`)) as {
    url?: string;
    error?: string;
  };
  const sync = (await inCS(`chrome.runtime.sendMessage({ type: "intel-sync" })`)) as { ok?: boolean; error?: string };
  expect(report.ok).not.toBe(true);
  expect(analyze.url).toBeUndefined();
  expect(analyze.error).toBeTruthy();
  expect(sync.ok).not.toBe(true);
  expect(events()).toHaveLength(0);
  expect(received.filter((x) => x.url.includes("intel-bundle"))).toHaveLength(0);
  await page.close();
  await victim.close();
});

test("SF-1/SF-5: privacy-event from the content script is schema-checked, attributed to the sender, and off when disabled", async () => {
  await configure({ modules: MODULES, autoReport: true, apiBase: api(), deviceToken: TOKEN });
  const { page, inCS } = await aiPageWithContentScript();
  received.length = 0;
  const send = (m: object) =>
    inCS(`chrome.runtime.sendMessage(${JSON.stringify({ type: "privacy-event", action: "masked-or-ignored", ...m })})`);
  await send({ site: "forged.example", rules: ["PRIV-PII"], counts: { tw_national_id: 1 } });
  await expect.poll(() => events().length).toBe(1);
  expect(JSON.parse(events()[0].body).site).not.toBe("forged.example");
  // malformed payloads are rejected and change nothing
  const before = await sw.evaluate(async () => (await chrome.storage.local.get("privacyStats")).privacyStats ?? {});
  await send({ rules: ["URL-IP-HOST"], counts: { tw_national_id: 1 } });
  await send({ rules: ["PRIV-PII"], counts: { tw_national_id: "9".repeat(5) } });
  await send({ rules: ["PRIV-PII"], counts: { tw_national_id: -5 } });
  const after = await sw.evaluate(async () => (await chrome.storage.local.get("privacyStats")).privacyStats ?? {});
  expect(after).toEqual(before);
  expect(events()).toHaveLength(1);
  // module disabled: nothing is counted or reported even if an already-injected script keeps sending
  await sw.evaluate(async () => {
    const cur = (await chrome.storage.local.get("settings")).settings as { modules: Record<string, boolean> } & Record<
      string,
      unknown
    >;
    await chrome.storage.local.set({ settings: { ...cur, modules: { ...cur.modules, privacy_shield: false } } });
  });
  await send({ rules: ["PRIV-PII"], counts: { tw_national_id: 1 } });
  await page.waitForTimeout(300);
  expect(events()).toHaveLength(1);
  await page.close();
});

test("SF-2: the content-script context cannot read the device token or API settings", async () => {
  await configure({ modules: MODULES, autoReport: false, apiBase: api(), deviceToken: TOKEN });
  const { page, inCS } = await aiPageWithContentScript();
  const seen = (await inCS(
    `chrome.storage.local.get("settings").then(s => JSON.stringify(s), e => "error:" + e.message)`,
  )) as string;
  console.log("SF2_SEEN", seen);
  expect(seen).not.toContain(TOKEN);
  expect(seen).not.toContain("apiBase");
  await page.close();
});

test("SF-5: page script cannot drive the Privacy Shield banner with synthetic events", async () => {
  await configure({ modules: MODULES, autoReport: true, apiBase: api(), deviceToken: TOKEN });
  const { page } = await aiPageWithContentScript();
  received.length = 0;
  const before = await sw.evaluate(async () => (await chrome.storage.local.get("privacyStats")).privacyStats ?? {});
  const clicked = await page.evaluate(async () => {
    const t = document.createElement("textarea");
    document.body.appendChild(t);
    t.value = "客戶身分證 A123456789";
    t.dispatchEvent(new Event("input", { bubbles: true }));
    await new Promise((r) => setTimeout(r, 500));
    const btn = document.querySelector("cybershield-privacy")?.shadowRoot?.querySelector<HTMLButtonElement>(".i");
    btn?.click();
    return !!btn;
  });
  await page.waitForTimeout(500);
  expect(events(), `banner button reachable from page: ${clicked}`).toHaveLength(0);
  const after = await sw.evaluate(async () => (await chrome.storage.local.get("privacyStats")).privacyStats ?? {});
  expect(after).toEqual(before);
  await page.close();
});

test("Privacy Shield checks a paste into a rich editor that fires no input event (real Chrome finding)", async () => {
  // chatgpt.com uses ProseMirror: it handles paste itself and inserts the text without an "input" event, so a pasted
  // secret was never checked (found in manual Chrome acceptance, 2026-11-30). This editor mimics that.
  await configure({ modules: MODULES, autoReport: false, apiBase: api(), deviceToken: TOKEN });
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: api() });
  const { page } = await aiPageWithContentScript();
  await page.evaluate(() => {
    const ed = document.createElement("div");
    ed.id = "pm";
    ed.contentEditable = "true";
    ed.innerHTML = "<p></p>";
    ed.style.minHeight = "40px";
    ed.addEventListener("paste", (e) => {
      e.preventDefault();
      const text = e.clipboardData?.getData("text/plain") ?? "";
      setTimeout(() => (ed.querySelector("p")!.textContent += text), 0); // editor-side insert, no input event
    });
    document.body.appendChild(ed);
  });
  const host = page.locator("cybershield-privacy");
  // page script forging a paste: content changed by script + synthetic ClipboardEvent -> ignored (not trusted)
  await page.evaluate(() => {
    const p = document.querySelector("#pm p")!;
    p.textContent = "客戶身分證 A123456789";
    p.dispatchEvent(new ClipboardEvent("paste", { bubbles: true }));
  });
  await page.waitForTimeout(600);
  expect(await host.count()).toBe(0);
  // a real paste (trusted Ctrl+V) is checked once the editor has inserted the text
  await page.evaluate(() => (document.querySelector("#pm p")!.textContent = ""));
  await page.bringToFront();
  await page.evaluate(() => navigator.clipboard.writeText("客戶身分證 A123456789"));
  await page.click("#pm");
  await page.keyboard.press("Control+V");
  await expect(page.locator("#pm")).toContainText("A123456789");
  await expect(host).toHaveAttribute("data-cs-summary", /身分證字號/);
  await page.close();
});

test("SF-3: a non-loopback http apiBase is refused before any request carries the token", async () => {
  await configure({ modules: MODULES, apiBase: `http://api.example:${port}`, deviceToken: TOKEN });
  received.length = 0;
  const r = await sw.evaluate(async () => {
    const g = globalThis as unknown as {
      __csSyncIntel: () => Promise<{ ok: boolean }>;
      __csReport: (e: unknown) => Promise<{ ok: boolean }>;
      __csBuildEvent: (m: string, s: string, f: { rule_id: string }[]) => unknown;
    };
    return [
      await g.__csSyncIntel(),
      await g
        .__csReport(g.__csBuildEvent("scamlens", "x.example", [{ rule_id: "URL-NO-TLS" }]))
        .catch((e) => ({ ok: false, e: String(e) })),
    ];
  });
  expect(r.map((x) => x.ok)).toEqual([false, false]);
  expect(received.filter((x) => x.auth.includes(TOKEN))).toHaveLength(0);
});

test("SF-3: credentialed requests do not follow redirects", async () => {
  await configure({ modules: MODULES, apiBase: `${api()}/redir`, deviceToken: TOKEN });
  received.length = 0;
  await sw.evaluate(async () => {
    const g = globalThis as unknown as {
      __csSyncIntel: () => Promise<unknown>;
      __csReport: (e: unknown) => Promise<unknown>;
      __csBuildEvent: (m: string, s: string, f: { rule_id: string }[]) => unknown;
    };
    await g.__csSyncIntel().catch(() => undefined);
    await g.__csReport(g.__csBuildEvent("scamlens", "x.example", [{ rule_id: "URL-NO-TLS" }])).catch(() => undefined);
  });
  expect(received.filter((x) => x.url === "/stolen")).toHaveLength(0);
});

test("SF-6: a 304 that completes after the user disabled blocking does not re-install rules", async () => {
  await configure({ modules: MODULES, apiBase: api(), deviceToken: TOKEN, intelBlock: true });
  mode = "ok";
  const first = await sw.evaluate(() =>
    (globalThis as unknown as { __csSyncIntel: () => Promise<{ ok: boolean }> }).__csSyncIntel(),
  );
  expect(first.ok).toBe(true);
  const rules = () =>
    sw.evaluate(
      async () => (await chrome.declarativeNetRequest.getDynamicRules()).filter((r) => r.id >= 100000).length,
    );
  expect(await rules()).toBeGreaterThan(0);
  mode = "hold304";
  release = null;
  await sw.evaluate(() => {
    (globalThis as unknown as Record<string, unknown>).__pending = (
      globalThis as unknown as { __csSyncIntel: () => Promise<unknown> }
    ).__csSyncIntel();
  });
  await expect.poll(() => release !== null).toBe(true); // the request is in flight
  // the user turns blocking off meanwhile (what options "save" does: store the setting, then re-align rules)
  await sw.evaluate(async () => {
    const cur = (await chrome.storage.local.get("settings")).settings as { modules: Record<string, boolean> } & Record<
      string,
      unknown
    >;
    await chrome.storage.local.set({ settings: { ...cur, intelBlock: false } });
    await (globalThis as unknown as { __csApplyBlocking: (on: boolean) => Promise<unknown> }).__csApplyBlocking(false);
  });
  expect(await rules()).toBe(0);
  release!();
  await sw.evaluate(() => (globalThis as unknown as { __pending: Promise<unknown> }).__pending);
  mode = "ok";
  expect(await rules()).toBe(0);
});
