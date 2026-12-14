// Service worker. Runs ScamLens analysis on demand (activeTab), keeps settings, and — only if the user configured
// an API URL + device token and enabled reporting — sends minimal events (rule IDs, registered domain, counts).
import { analyzePage, overall, type PageSnapshot } from "./lib/page";
import { parseUrl } from "./lib/url";
import type { Finding } from "./lib/rules";
import { DEFAULT_SETTINGS, AI_SITES, type Settings } from "./settings";
import { RULE_ID_BASE, buildBlockRules, matchHost, verifyBundle, type IntelBundle, type IntelMeta } from "./lib/intel";
import { finding as mkFinding } from "./lib/rules";
import { apiBaseProblem, apiUrl } from "./lib/apibase";

declare const __TEST__: boolean;
const VERSION = chrome.runtime.getManifest().version;

// SF-2: settings (device token, API URL) live in storage.local, which Chrome exposes to content scripts by default.
// Restrict it to extension pages + this worker; the content script gets only what it needs via "privacy-config".
type AccessLevelArea = { setAccessLevel?: (o: { accessLevel: string }) => Promise<void> };
const storageLocked: Promise<boolean> = (async () => {
  try {
    const area = chrome.storage.local as unknown as AccessLevelArea;
    if (!area.setAccessLevel) return false;
    await area.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
    return true;
  } catch {
    return false;
  }
})();

export async function getSettings(): Promise<Settings> {
  const s = await chrome.storage.local.get("settings");
  return { ...DEFAULT_SETTINGS, ...(s.settings ?? {}) };
}

/** Runs inside the page (serialized by chrome.scripting): must not reference anything outside itself. */
function collectSnapshot(): PageSnapshot {
  const visible = (document.body?.innerText ?? "").slice(0, 20000);
  const hidden: string[] = [];
  for (const el of Array.from(document.body?.querySelectorAll("*") ?? []).slice(0, 5000)) {
    const st = getComputedStyle(el);
    const hiddenStyle =
      st.display === "none" || st.visibility === "hidden" || Number(st.opacity) === 0 || parseFloat(st.fontSize) < 2;
    const txt = (el as HTMLElement).innerText ?? el.textContent ?? "";
    if (hiddenStyle && txt.trim() && el.children.length === 0) hidden.push(txt.trim());
    if (hidden.join(" ").length > 5000) break;
  }
  return {
    url: location.href,
    title: document.title.slice(0, 300),
    text: visible,
    hiddenText: hidden.join("\n").slice(0, 5000),
    passwordFields: document.querySelectorAll('input[type="password"]').length,
    forms: Array.from(document.forms)
      .slice(0, 20)
      .map((f) => ({
        action: f.getAttribute("action") ?? "",
        hasPassword: !!f.querySelector('input[type="password"]'),
      })),
  };
}

export interface TabResult {
  url: string;
  site: string;
  level: string;
  findings: Finding[];
  analyzedAt: string;
}

async function analyzeTab(tabId: number): Promise<TabResult> {
  const settings = await getSettings();
  const [res] = await chrome.scripting.executeScript({ target: { tabId }, func: collectSnapshot });
  const snap = res.result as PageSnapshot;
  const findings = settings.modules.scamlens
    ? analyzePage(snap, { webAgentShield: settings.modules.web_agent_shield })
    : [];
  let site = "";
  try {
    site = parseUrl(snap.url).registered;
  } catch {
    /* non-http pages */
  }
  // On-demand 165 match (ADR-040): local copy only, no network request, no new permission.
  try {
    const hit = matchHost(await intelSet(), new URL(snap.url).hostname);
    if (hit) findings.unshift(mkFinding("INTEL-TW165-DOMAIN", `165 停止解析清單：${hit}`));
  } catch {
    /* non-http pages */
  }
  const out: TabResult = {
    url: snap.url,
    site,
    level: overall(findings),
    findings,
    analyzedAt: new Date().toISOString(),
  };
  await chrome.storage.session.set({ [`tab:${tabId}`]: out });
  await chrome.action.setBadgeText({ tabId, text: out.level === "high" ? "!" : out.level === "medium" ? "?" : "" });
  await chrome.action.setBadgeBackgroundColor({ tabId, color: out.level === "high" ? "#c0392b" : "#b9770e" });
  return out;
}

// ----------------------------------------------------------------------------- 165 intel sync (ADR-040)
let intelCache: { sha: string; set: Set<string> } | null = null;

async function intelSet(): Promise<Set<string>> {
  const { intelMeta, intelDomains } = await chrome.storage.local.get(["intelMeta", "intelDomains"]);
  const sha = (intelMeta as IntelMeta | undefined)?.sha256 ?? "";
  if (!intelCache || intelCache.sha !== sha)
    intelCache = { sha, set: new Set((intelDomains as string[] | undefined) ?? []) };
  return intelCache.set;
}

export interface BlockingState {
  enabled: boolean; // the user's setting
  rules: number; // CyberShield-managed dynamic rules actually installed
  error?: string;
  message: string;
}

/**
 * Make the installed DNR rules match the user's setting. Turning blocking off REMOVES every CyberShield-managed rule
 * (ids >= RULE_ID_BASE); it never just flips a flag. Failures are reported, not thrown, so the caller can show the
 * real state instead of "enabled".
 */
let blockingQueue: Promise<unknown> = Promise.resolve();

/** SF-6: serialized, so a slow sync can never interleave with a disable; no argument = read the CURRENT setting. */
export function applyBlocking(enabled?: boolean): Promise<BlockingState> {
  const run = blockingQueue.then(async () => applyBlockingNow(enabled ?? (await getSettings()).intelBlock));
  blockingQueue = run.catch(() => undefined);
  return run;
}

async function applyBlockingNow(enabled: boolean): Promise<BlockingState> {
  let error: string | undefined;
  try {
    const existing = (await chrome.declarativeNetRequest.getDynamicRules())
      .filter((r) => r.id >= RULE_ID_BASE)
      .map((r) => r.id);
    const domains = ((await chrome.storage.local.get("intelDomains")).intelDomains as string[] | undefined) ?? [];
    const { rules } = enabled ? buildBlockRules(domains) : { rules: [] };
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: existing, addRules: rules });
  } catch (e) {
    error = String((e as Error)?.message ?? e);
  }
  const rules = (await chrome.declarativeNetRequest.getDynamicRules().catch(() => [])).filter(
    (r) => r.id >= RULE_ID_BASE,
  ).length;
  const state: BlockingState = {
    enabled,
    rules,
    error,
    message: error
      ? `封鎖規則更新失敗（${error}），目前生效的規則：${rules} 條`
      : enabled
        ? rules
          ? `自動封鎖已啟用（${rules} 條規則）`
          : "自動封鎖已啟用，但尚未有情資可封鎖（請先同步）"
        : "自動封鎖已關閉，沒有任何封鎖規則",
  };
  await chrome.storage.local.set({ intelBlockState: { ...state, at: new Date().toISOString() } });
  return state;
}

export async function syncIntel(): Promise<{ ok: boolean; message: string }> {
  const s = await getSettings();
  if (!s.apiBase || !s.deviceToken) return { ok: false, message: "尚未連線 Dashboard（請先用綁定碼連線）" };
  const bad = apiBaseProblem(s.apiBase); // SF-3: checked before every credentialed request
  if (bad) return { ok: false, message: `API 網址不安全，未送出請求：${bad}` };
  const prev = (await chrome.storage.local.get("intelMeta")).intelMeta as IntelMeta | undefined;
  let r: Response;
  try {
    r = await fetch(apiUrl(s.apiBase, "/api/browser/intel-bundle"), {
      headers: { Authorization: `Bearer ${s.deviceToken}`, ...(prev?.etag ? { "If-None-Match": prev.etag } : {}) },
      credentials: "omit",
      redirect: "error", // SF-3: a credentialed request never follows a redirect
    });
  } catch {
    return { ok: false, message: "無法連線伺服器，沿用先前的情資" }; // keep the previous copy and rules
  }
  if (r.status === 304 && prev) {
    await chrome.storage.local.set({ intelMeta: { ...prev, synced_at: new Date().toISOString() } });
    const st = await applyBlocking(); // SF-6: the setting as it is NOW (inside the queue), not when the sync started
    return st.error ? { ok: false, message: `情資已是最新；${st.message}` } : { ok: true, message: "情資已是最新" };
  }
  if (!r.ok) {
    const why =
      r.status === 404
        ? "伺服器尚未匯入 165 情資"
        : r.status === 401
          ? "裝置權杖無效或已撤銷，請重新綁定"
          : `同步失敗（${r.status}）`;
    return { ok: false, message: why }; // keep the previous copy and rules
  }
  let b: IntelBundle;
  try {
    b = (await r.json()) as IntelBundle;
  } catch {
    return { ok: false, message: "下載中斷或格式錯誤，沿用先前的情資" }; // truncated body: keep the previous copy and rules
  }
  const problem = await verifyBundle(b);
  if (problem) return { ok: false, message: `已拒絕下載的情資：${problem}` }; // keep the previous copy
  const { rules, skipped } = buildBlockRules(b.domains);
  const meta: IntelMeta = {
    title: b.title,
    source_url: b.source_url,
    license: b.license,
    retrieved_at: b.retrieved_at,
    latest_period: b.latest_period,
    max_age_days: b.max_age_days,
    count: b.count,
    sha256: b.sha256,
    etag: r.headers.get("ETag") ?? "",
    synced_at: new Date().toISOString(),
    rules: rules.length,
    skipped_non_ascii: skipped,
  };
  await chrome.storage.local.set({ intelDomains: b.domains, intelMeta: meta });
  intelCache = null;
  const st = await applyBlocking(); // current setting, read inside the serialized queue
  if (st.error) return { ok: false, message: `已同步 ${b.count.toLocaleString()} 個網域；${st.message}` };
  return { ok: true, message: `已同步 ${b.count.toLocaleString()} 個網域` };
}

export const INTEL_SYNC_MINUTES = 12 * 60;

/**
 * The service worker restarts often (idle timeout); re-creating the alarm on every start would push the next sync
 * 12 hours further each time, so it might never fire. Only create it when it does not exist (first install, after
 * an update or a browser restart that dropped it); then sync once if the local copy is missing or older than 12 h.
 */
export async function ensureIntelAlarm(): Promise<void> {
  if (!chrome.alarms) return;
  if (!(await chrome.alarms.get("intel-sync")))
    await chrome.alarms.create("intel-sync", { periodInMinutes: INTEL_SYNC_MINUTES });
}

void ensureIntelAlarm();
// Install, extension update, browser start: rules persist on their own; re-align them with the setting anyway.
chrome.runtime.onInstalled.addListener(() => void applyBlocking());
chrome.runtime.onStartup.addListener(() => void applyBlocking());
chrome.alarms?.onAlarm.addListener((a) => {
  if (a.name === "intel-sync") void syncIntel().catch(() => undefined);
});

/** Minimal event: module, registered domain, rule IDs, short redacted hints or counts. Never page text or prompts. */
export function buildEvent(
  module: string,
  site: string,
  findings: { rule_id: string; detail?: string }[],
  counts: Record<string, number> = {},
) {
  return {
    module,
    site,
    findings: findings.slice(0, 30).map((f) => ({ rule_id: f.rule_id, detail: (f.detail ?? "").slice(0, 200) })),
    counts,
    client_version: VERSION,
  };
}

async function report(event: ReturnType<typeof buildEvent>): Promise<{ ok: boolean; message: string }> {
  const s = await getSettings();
  if (!s.apiBase || !s.deviceToken) return { ok: false, message: "尚未設定 Dashboard 網址與裝置權杖" };
  const bad = apiBaseProblem(s.apiBase);
  if (bad) return { ok: false, message: `API 網址不安全，未送出回報：${bad}` };
  let r: Response;
  try {
    r = await fetch(apiUrl(s.apiBase, "/api/browser/events"), {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${s.deviceToken}` },
      body: JSON.stringify(event),
      credentials: "omit",
      redirect: "error",
    });
  } catch {
    return { ok: false, message: "無法連線伺服器（或伺服器要求轉址，已拒絕）" };
  }
  if (!r.ok) return { ok: false, message: `回報失敗（${r.status}）` };
  return { ok: true, message: "已回報至企業 Dashboard（待人工確認）" };
}

async function registerPrivacyScripts(): Promise<void> {
  const s = await getSettings();
  const existing = await chrome.scripting.getRegisteredContentScripts({ ids: ["privacy-shield"] });
  if (existing.length) await chrome.scripting.unregisterContentScripts({ ids: ["privacy-shield"] });
  if (!s.modules.privacy_shield) return;
  const granted = await chrome.permissions.contains({ origins: AI_SITES });
  if (!granted) return;
  await chrome.scripting.registerContentScripts([
    { id: "privacy-shield", matches: AI_SITES, js: ["privacy.js"], runAt: "document_idle", allFrames: false },
  ]);
}

chrome.runtime.onInstalled.addListener(() => void registerPrivacyScripts());
chrome.runtime.onStartup.addListener(() => void registerPrivacyScripts());
chrome.permissions.onAdded.addListener(() => void registerPrivacyScripts());
chrome.permissions.onRemoved.addListener(() => void registerPrivacyScripts());

// ----------------------------------------------------------------------------- messages
const PRIV_RULES = new Set(["PRIV-SECRET", "PRIV-PII", "PRIV-CUSTOM"]);
const COUNT_KEY = /^[a-z0-9_]{1,40}$/;

/** SF-1/SF-5: strict shape for the only event a content script may send; anything else is dropped. */
function validPrivacyEvent(msg: Record<string, unknown>): { rules: string[]; counts: Record<string, number> } | null {
  if (msg.action !== "masked-or-ignored" || !Array.isArray(msg.rules) || !msg.rules.length || msg.rules.length > 3)
    return null;
  if (!msg.rules.every((r) => typeof r === "string" && PRIV_RULES.has(r))) return null;
  if (!msg.counts || typeof msg.counts !== "object" || Array.isArray(msg.counts)) return null;
  const entries = Object.entries(msg.counts as Record<string, unknown>);
  if (!entries.length || entries.length > 20) return null;
  const okCount = (v: unknown) => Number.isInteger(v) && (v as number) >= 1 && (v as number) <= 10000; // backend cap
  if (!entries.every(([k, v]) => COUNT_KEY.test(k) && okCount(v))) return null;
  return { rules: [...new Set(msg.rules as string[])], counts: Object.fromEntries(entries) as Record<string, number> };
}

/** Same notion of "site" the content script used, but from Chrome's view of the sender, never from the message. */
function senderSite(url: string): string {
  return new URL(url).hostname.split(".").slice(-2).join(".");
}

// SF-5: at most 10 privacy events per tab per 10 minutes. In memory only (resets when the worker restarts);
// the server's per-token hourly cap is the durable limit.
const privacyEventTimes = new Map<number, number[]>();
function allowPrivacyEvent(tabId: number): boolean {
  const now = Date.now();
  const recent = (privacyEventTimes.get(tabId) ?? []).filter((t) => now - t < 10 * 60_000);
  if (recent.length >= 10) return false;
  recent.push(now);
  privacyEventTimes.set(tabId, recent);
  return true;
}

async function handleContentScript(
  msg: Record<string, unknown>,
  sender: chrome.runtime.MessageSender,
): Promise<unknown> {
  const s = await getSettings();
  if (!s.modules.privacy_shield) return { error: "privacy shield is off" }; // disabled: an injected script is inert
  if (msg.type === "privacy-config") return { enabled: true, customRules: s.customRules };
  if (msg.type !== "privacy-event" || !sender.tab?.id || !/^https?:/.test(sender.url ?? ""))
    return { error: "not allowed" };
  const ev = validPrivacyEvent(msg);
  if (!ev) return { error: "invalid event" };
  if (!allowPrivacyEvent(sender.tab.id)) return { error: "rate limited" };
  const stats = ((await chrome.storage.local.get("privacyStats")).privacyStats ?? {}) as Record<string, number>;
  for (const [k, v] of Object.entries(ev.counts)) stats[k] = (Number.isFinite(stats[k]) ? stats[k] : 0) + v;
  await chrome.storage.local.set({ privacyStats: stats });
  if (s.autoReport) {
    const site = senderSite(sender.url as string);
    return await report(
      buildEvent(
        "privacy_shield",
        site,
        ev.rules.map((r) => ({ rule_id: r })),
        ev.counts,
      ),
    );
  }
  return { ok: true };
}

async function handleExtensionPage(msg: Record<string, unknown>): Promise<unknown> {
  switch (msg.type) {
    case "analyze-active-tab": {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab?.id || !/^https?:/.test(tab.url ?? "")) return { error: "此頁面無法分析（只支援 http/https 網頁）" };
      return await analyzeTab(tab.id);
    }
    case "report-tab": {
      const r = (await chrome.storage.session.get(`tab:${msg.tabId}`))[`tab:${msg.tabId}`] as TabResult | undefined;
      if (!r || !r.findings.length) return { ok: false, message: "沒有可回報的發現" };
      return await report(buildEvent("scamlens", r.site, r.findings));
    }
    case "settings-changed": {
      await registerPrivacyScripts();
      return { ok: true, blocking: await applyBlocking() };
    }
    case "intel-sync":
      return await syncIntel();
    default:
      return { error: "unknown message" };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !msg || typeof msg !== "object") return false;
  // SF-1: extension pages (popup/options) are trusted. A content script runs inside a third-party renderer, so it may
  // only fetch its own config or send a privacy event. sender.url is set by Chrome, not chosen by the message.
  // (A popup/options page opened in a tab also has sender.tab, so sender.tab cannot tell the two apart.)
  const fromExtensionPage = (sender.url ?? "").startsWith(chrome.runtime.getURL(""));
  (fromExtensionPage ? handleExtensionPage(msg) : handleContentScript(msg, sender)).then(sendResponse, (e) =>
    sendResponse({ error: String(e?.message ?? e) }),
  );
  return true;
});

if (__TEST__) {
  // Test-build-only hook so Playwright can trigger analysis without a real toolbar click (activeTab gesture).
  (globalThis as unknown as Record<string, unknown>).__csAnalyzeTab = analyzeTab;
  (globalThis as unknown as Record<string, unknown>).__csReport = report;
  (globalThis as unknown as Record<string, unknown>).__csBuildEvent = buildEvent;
  (globalThis as unknown as Record<string, unknown>).__csRegister = registerPrivacyScripts;
  (globalThis as unknown as Record<string, unknown>).__csSyncIntel = syncIntel;
  (globalThis as unknown as Record<string, unknown>).__csEnsureIntelAlarm = ensureIntelAlarm;
  (globalThis as unknown as Record<string, unknown>).__csApplyBlocking = applyBlocking;
  (globalThis as unknown as Record<string, unknown>).__csStorageLocked = storageLocked;
}
