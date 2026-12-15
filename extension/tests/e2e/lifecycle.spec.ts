// Blocking lifecycle E2E (ADR-040, revised 2026-11-30). declarativeNetRequest is a REQUIRED permission, so the only
// thing standing between install and blocking is the user's explicit opt-in. This suite drives the real options and
// popup pages and checks the ACTUAL dynamic rules at every step: first install, enable, disable, declined consent,
// auto-sync while off, rule-creation failure, interrupted download, stale list, browser restart and extension update.
// Synthetic *.example domains resolved to 127.0.0.1 only; no real site is ever visited.
import { chromium, expect, test, type BrowserContext, type Page, type Worker } from "@playwright/test";
import { createHash } from "node:crypto";
import { createServer, type Server } from "node:http";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIX = path.resolve(__dirname, "../fixtures");
// A private copy of the test build, so the "extension update" step can bump its version on disk.
const EXT = mkdtempSync(path.join(tmpdir(), "cs-ext-build-"));
cpSync(path.resolve(__dirname, "../../dist-test"), EXT, { recursive: true });
const PROFILE = mkdtempSync(path.join(tmpdir(), "cs-ext-profile-"));
const TOKEN = "csdt_lifecycle_test";
const DOMAINS = ["blocked-site.example", "listed-only.example"];
const SHA = createHash("sha256").update(DOMAINS.join("\n")).digest("hex");

let server: Server;
let port = 0;
let mode: "ok" | "partial" = "ok";
let bundleRequests = 0;
let context: BrowserContext;
let sw: Worker;

test.describe.configure({ mode: "serial" });

async function launch() {
  context = await chromium.launchPersistentContext(PROFILE, {
    channel: "chromium",
    headless: true,
    args: [
      `--disable-extensions-except=${EXT}`,
      `--load-extension=${EXT}`,
      "--host-resolver-rules=MAP *.example 127.0.0.1",
    ],
  });
  sw = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
}

test.beforeAll(async () => {
  server = createServer((req, res) => {
    if (req.url === "/api/browser/intel-bundle") {
      bundleRequests++;
      if (req.headers.authorization !== `Bearer ${TOKEN}`) return void res.writeHead(401).end();
      const body = JSON.stringify({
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
      if (mode === "partial") {
        // interrupted update: headers promise the full body, the connection dies half-way
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Length": String(body.length * 2),
          ETag: '"partial"',
        });
        res.write(body.slice(0, Math.floor(body.length / 2)));
        return void setTimeout(() => res.destroy(), 50);
      }
      if (req.headers["if-none-match"] === `"${SHA}"`) return void res.writeHead(304).end();
      res.writeHead(200, { "Content-Type": "application/json", ETag: `"${SHA}"` });
      return void res.end(body);
    }
    let content: Buffer;
    try {
      content = readFileSync(path.join(FIX, "benign.html"));
    } catch {
      return void res.writeHead(404).end();
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(content);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  port = (server.address() as { port: number }).port;
  await launch();
});

test.afterAll(async () => {
  await context?.close();
  server?.close();
});

const extId = () => sw.url().split("/")[2];
const rules = () => sw.evaluate(async () => (await chrome.declarativeNetRequest.getDynamicRules()).length);
const setting = () =>
  sw.evaluate(
    async () =>
      ((await chrome.storage.local.get("settings")).settings as { intelBlock?: boolean } | undefined)?.intelBlock ??
      false,
  );
const sync = () =>
  sw.evaluate(() =>
    (globalThis as unknown as { __csSyncIntel: () => Promise<{ ok: boolean; message: string }> }).__csSyncIntel(),
  );

async function blocked(host: string): Promise<boolean> {
  const p = await context.newPage();
  try {
    await p.goto(`http://${host}:${port}/benign.html`);
    return false;
  } catch (e) {
    if (/ERR_BLOCKED_BY_CLIENT/.test(String(e))) return true;
    throw e;
  } finally {
    await p.close();
  }
}

async function popupIntel(): Promise<string> {
  const p = await context.newPage();
  await p.goto(`chrome-extension://${extId()}/popup.html`);
  const el = p.locator("#intel-status");
  await expect(el).not.toBeEmpty();
  const text = (await el.textContent()) ?? "";
  await p.close();
  return text;
}

/** Toggle "auto-block" in the real options page and press Save; `consent` answers the confirm dialog if shown. */
async function saveBlocking(
  on: boolean,
  consent = true,
): Promise<{ msg: string; saved: string; dialog: string | null }> {
  const p: Page = await context.newPage();
  let dialog: string | null = null;
  p.on("dialog", (d) => {
    dialog = d.message();
    void (consent ? d.accept() : d.dismiss());
  });
  await p.goto(`chrome-extension://${extId()}/options.html`);
  await p.locator("#intelBlock").setChecked(on);
  await p.locator("#save").click();
  await expect(p.locator("#saved")).not.toBeEmpty();
  const out = {
    msg: (await p.locator("#intel-msg").textContent()) ?? "",
    saved: (await p.locator("#saved").textContent()) ?? "",
    dialog,
  };
  await p.close();
  return out;
}

test("first install: DNR is granted at install, yet no rule exists and blocking is off", async () => {
  const granted = await sw.evaluate(() => chrome.permissions.contains({ permissions: ["declarativeNetRequest"] }));
  expect(granted).toBe(true); // required permission: there is no runtime request any more
  expect(await setting()).toBe(false);
  expect(await rules()).toBe(0);
  expect(await popupIntel()).toContain("尚未同步");
  // connect to the (mock) server and sync: the list arrives, still nothing is blocked
  await sw.evaluate(
    async ([api, token]) => {
      const cur = (await chrome.storage.local.get("settings")).settings ?? {};
      await chrome.storage.local.set({ settings: { ...cur, apiBase: api, deviceToken: token } });
    },
    [`http://127.0.0.1:${port}`, TOKEN],
  );
  expect((await sync()).ok).toBe(true);
  expect(await rules()).toBe(0);
  expect(await blocked("blocked-site.example")).toBe(false);
  expect(await popupIntel()).toContain("只在你按「分析此頁」時比對");
});

test("declining the consent dialog keeps blocking off", async () => {
  const r = await saveBlocking(true, false);
  expect(r.dialog).toContain("是否啟用");
  expect(await setting()).toBe(false);
  expect(await rules()).toBe(0);
});

test("enable in options: consent, rules installed, listed site blocked, popup agrees", async () => {
  const r = await saveBlocking(true);
  expect(r.dialog).toContain("關閉後封鎖規則會立即移除");
  expect(r.msg).toContain("自動封鎖已啟用（1 條規則）");
  expect(r.saved).toBe("已儲存");
  expect(await setting()).toBe(true);
  expect(await rules()).toBe(1);
  expect(await blocked("www.blocked-site.example")).toBe(true);
  expect(await blocked("not-listed.example")).toBe(false);
  expect(await popupIntel()).toContain("已啟用自動封鎖");
});

test("disable in options removes every rule; popup agrees", async () => {
  const r = await saveBlocking(false);
  expect(r.dialog).toBeNull(); // turning off never needs a dialog
  expect(r.msg).toContain("沒有任何封鎖規則");
  expect(await rules()).toBe(0);
  expect(await blocked("blocked-site.example")).toBe(false);
  expect(await popupIntel()).toContain("只在你按「分析此頁」時比對");
});

test("12-hour auto-sync (alarm fired early) never re-enables blocking the user turned off", async () => {
  // the alarm exists with the 12 h period, and re-running the startup code does not push it back
  const before = await sw.evaluate(() => chrome.alarms.get("intel-sync"));
  expect(before?.periodInMinutes).toBe(720);
  await sw.evaluate(() =>
    (globalThis as unknown as { __csEnsureIntelAlarm: () => Promise<void> }).__csEnsureIntelAlarm(),
  );
  expect((await sw.evaluate(() => chrome.alarms.get("intel-sync")))?.scheduledTime).toBe(before?.scheduledTime);
  // force a full download (no ETag), then fire the SAME alarm name soon, through the real onAlarm listener
  await sw.evaluate(async () => {
    const { intelMeta } = await chrome.storage.local.get("intelMeta");
    await chrome.storage.local.set({ intelMeta: { ...(intelMeta as object), etag: "" } });
    await chrome.alarms.create("intel-sync", { when: Date.now() + 500 });
  });
  const n = bundleRequests;
  await expect.poll(() => bundleRequests, { timeout: 45_000 }).toBeGreaterThan(n);
  await expect
    .poll(
      async () =>
        await sw.evaluate(
          async () => ((await chrome.storage.local.get("intelMeta")).intelMeta as { etag: string }).etag,
        ),
    )
    .toBe(`"${SHA}"`);
  expect(await setting()).toBe(false);
  expect(await rules()).toBe(0);
  expect(await blocked("blocked-site.example")).toBe(false);
  // restore the 12 h schedule for later steps
  await sw.evaluate(async () => {
    await chrome.alarms.clear("intel-sync");
    await (globalThis as unknown as { __csEnsureIntelAlarm: () => Promise<void> }).__csEnsureIntelAlarm();
  });
});

test("rule-creation failure is reported, not shown as enabled", async () => {
  await sw.evaluate(() => {
    const g = globalThis as unknown as { __realUpdate?: unknown };
    g.__realUpdate = chrome.declarativeNetRequest.updateDynamicRules;
    Object.defineProperty(chrome.declarativeNetRequest, "updateDynamicRules", {
      configurable: true,
      writable: true,
      value: () => Promise.reject(new Error("simulated quota exceeded")),
    });
  });
  try {
    const r = await saveBlocking(true);
    expect(r.msg).toContain("封鎖規則更新失敗");
    expect(r.msg).toContain("simulated quota exceeded");
    expect(r.saved).toBe("已儲存，但封鎖規則建立失敗");
    expect(await rules()).toBe(0);
    const pop = await popupIntel();
    expect(pop).toContain("目前沒有生效的封鎖規則");
    expect(pop).not.toContain("已啟用自動封鎖");
  } finally {
    await sw.evaluate(() => {
      const g = globalThis as unknown as { __realUpdate: unknown };
      Object.defineProperty(chrome.declarativeNetRequest, "updateDynamicRules", {
        configurable: true,
        writable: true,
        value: g.__realUpdate,
      });
    });
  }
  // the next real save recovers
  const ok = await saveBlocking(true);
  expect(ok.msg).toContain("自動封鎖已啟用（1 條規則）");
  expect(await rules()).toBe(1);
});

test("interrupted intel update keeps the previous verified list and its rules", async () => {
  await sw.evaluate(async () => {
    const { intelMeta } = await chrome.storage.local.get("intelMeta");
    await chrome.storage.local.set({ intelMeta: { ...(intelMeta as object), etag: "" } });
  });
  mode = "partial";
  const r = await sync();
  mode = "ok";
  expect(r.ok).toBe(false);
  expect(r.message).toMatch(/下載中斷|無法連線/);
  const domains = await sw.evaluate(async () => (await chrome.storage.local.get("intelDomains")).intelDomains);
  expect(domains).toEqual(DOMAINS);
  expect(await rules()).toBe(1);
  expect(await blocked("blocked-site.example")).toBe(true);
});

test("stale list keeps blocking and the popup says it is out of date", async () => {
  const old = new Date(Date.now() - 60 * 86_400_000).toISOString();
  await sw.evaluate(async (t) => {
    const { intelMeta } = await chrome.storage.local.get("intelMeta");
    await chrome.storage.local.set({ intelMeta: { ...(intelMeta as object), retrieved_at: t } });
  }, old);
  const pop = await popupIntel();
  expect(pop).toContain("已過期");
  expect(pop).toContain("已啟用自動封鎖");
  expect(await blocked("blocked-site.example")).toBe(true);
  expect((await sync()).ok).toBe(true); // a fresh sync clears it
  expect(await popupIntel()).not.toContain("已過期");
});

test("browser restart: setting, rules and alarm survive; blocking still enforced", async () => {
  await context.close();
  await launch();
  expect(await setting()).toBe(true);
  expect(await rules()).toBe(1);
  expect((await sw.evaluate(() => chrome.alarms.get("intel-sync")))?.periodInMinutes).toBe(720);
  expect(await blocked("blocked-site.example")).toBe(true);
});

test("extension update (new version on disk, browser relaunched): enabled state carried over, rules re-aligned", async () => {
  // Simulated update: the unpacked build gets a higher version and Chrome loads it on the next start (onInstalled
  // reason "update"). A real Web Store update is a manual acceptance step (docs/BROWSER_EXTENSION.md).
  const stamp = await sw.evaluate(
    async () => ((await chrome.storage.local.get("intelBlockState")).intelBlockState as { at: string }).at,
  );
  await context.close();
  const mf = path.join(EXT, "manifest.json");
  const m = JSON.parse(readFileSync(mf, "utf8"));
  m.version = "0.1.1";
  writeFileSync(mf, JSON.stringify(m, null, 2));
  await launch();
  expect(await sw.evaluate(() => chrome.runtime.getManifest().version)).toBe("0.1.1");
  // the onInstalled(update)/onStartup handlers re-applied the rules from the saved setting
  await expect
    .poll(() =>
      sw.evaluate(
        async () => ((await chrome.storage.local.get("intelBlockState")).intelBlockState as { at: string }).at,
      ),
    )
    .not.toBe(stamp);
  await expect.poll(rules).toBe(1);
  expect(await setting()).toBe(true);
  expect(await blocked("blocked-site.example")).toBe(true);
});

test("disabled before a restart stays disabled after it (no rule comes back)", async () => {
  expect((await saveBlocking(false)).msg).toContain("沒有任何封鎖規則");
  await context.close();
  await launch();
  expect(await setting()).toBe(false);
  expect(await rules()).toBe(0);
  expect((await sync()).ok).toBe(true);
  expect(await rules()).toBe(0);
  expect(await blocked("blocked-site.example")).toBe(false);
});
