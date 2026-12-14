import type { TabResult } from "./background";
import { RULE_ID_BASE, describe as describeIntel, type IntelMeta } from "./lib/intel";
import { NOT_COVERED, matchesPattern, shieldStatus } from "./lib/shieldstatus";
import { AI_SITES, DEFAULT_SETTINGS, type Settings } from "./settings";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const LEVEL: Record<string, string> = {
  high: "高風險",
  medium: "需留意",
  low: "低風險訊號",
  none: "未偵測到已知特徵（不代表安全）",
};

function esc(s: string): string {
  const d = document.createElement("div");
  d.textContent = s;
  return d.innerHTML;
}

async function settings(): Promise<Settings> {
  const s = await chrome.storage.local.get("settings");
  return { ...DEFAULT_SETTINGS, ...(s.settings ?? {}) };
}

function render(r: TabResult | { error: string }): void {
  const box = $("result");
  if ("error" in r) {
    box.textContent = r.error;
    return;
  }
  const items = r.findings
    .map(
      (f) =>
        `<div class="f ${f.severity}"><b>${esc(f.title)}</b><small>${esc(f.rule_id)}${f.detail ? "｜" + esc(f.detail) : ""}</small></div>`,
    )
    .join("");
  box.innerHTML = `<div class="level ${r.level}">${esc(r.site || r.url)}：${LEVEL[r.level]}</div>${items}`;
}

async function renderShield(enabled: boolean, tab: chrome.tabs.Tab | undefined): Promise<void> {
  const site = AI_SITES.find((p) => tab?.url && matchesPattern(tab.url, p));
  const permitted = site ? await chrome.permissions.contains({ origins: [site] }) : false;
  let probe: { active: boolean; inputs: number } | null = null;
  if (enabled && site && permitted && tab?.id !== undefined) {
    try {
      const [r] = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: () => ({
          active: document.documentElement.getAttribute("data-cybershield-privacy") === "active",
          inputs: document.querySelectorAll("textarea, [contenteditable='true'], [contenteditable='']").length,
        }),
      });
      probe = (r?.result as { active: boolean; inputs: number }) ?? null;
    } catch {
      probe = null;
    }
  }
  const st = shieldStatus({ moduleEnabled: enabled, url: tab?.url, supportedPatterns: AI_SITES, permitted, probe });
  const el = $("privacy-status");
  el.textContent = st.message;
  el.className = `shield ${st.level}`;
  $("not-covered").replaceChildren(
    ...NOT_COVERED.map((t) => Object.assign(document.createElement("li"), { textContent: t })),
  );
}

async function init(): Promise<void> {
  const s = await settings();
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  $("open-options").addEventListener("click", (e) => {
    e.preventDefault();
    void chrome.runtime.openOptionsPage();
  });
  $("modules").textContent =
    "已啟用：" +
    Object.entries(s.modules)
      .filter(([, v]) => v)
      .map(([k]) => k)
      .join("、");
  const analyze = $<HTMLButtonElement>("analyze");
  analyze.disabled = !s.modules.scamlens;
  analyze.addEventListener("click", async () => {
    analyze.disabled = true;
    const r = await chrome.runtime.sendMessage({ type: "analyze-active-tab" });
    analyze.disabled = false;
    render(r);
    $("report").hidden = !("findings" in r) || !r.findings.length || !s.deviceToken;
  });
  $("report").addEventListener("click", async () => {
    const r = await chrome.runtime.sendMessage({ type: "report-tab", tabId: tab?.id });
    $("report-msg").textContent = r.message ?? r.error ?? "";
  });
  await renderShield(s.modules.privacy_shield, tab);
  const { intelMeta } = await chrome.storage.local.get("intelMeta");
  const activeRules = (await chrome.declarativeNetRequest.getDynamicRules()).filter((r) => r.id >= RULE_ID_BASE).length;
  const st = describeIntel((intelMeta as IntelMeta | undefined) ?? null, s.intelBlock, Date.now(), activeRules);
  const el = $("intel-status");
  el.textContent = st.message;
  el.className = `shield ${st.level === "ok" ? "protected" : st.level}`;
  const gh = /^https:\/\/github\.com\/([\w.-]+)\/([\w.-]+)/.exec(tab?.url ?? "");
  if (gh && s.modules.supply_chain) {
    $("supply").hidden = false;
    $("to-scanner").addEventListener("click", () => {
      const base = (s.dashboardBase || "http://127.0.0.1:3000").replace(/\/$/, "");
      void chrome.tabs.create({
        url: `${base}/audit/skill?source=github&repo=${encodeURIComponent(`${gh[1]}/${gh[2]}`)}`,
      });
    });
  }
}

void init();
