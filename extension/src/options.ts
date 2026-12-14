import { assess, diff, type ExtInfo } from "./lib/extguard";
import { customRuleProblem, type CustomRule } from "./lib/privacy";
import { AI_SITES, DEFAULT_SETTINGS, type Settings } from "./settings";
import { apiBaseProblem, apiUrl } from "./lib/apibase";
import { EMPTY_STATS_TEXT, describePrivacyStats } from "./lib/privacystats";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
type ModuleKey = keyof Settings["modules"];

/** Local counters as a readable table (category, count) or an explanatory empty state; textContent only. */
function renderStats(raw: unknown): void {
  const box = $("stats");
  box.replaceChildren();
  const rows = describePrivacyStats(raw);
  if (!rows.length) {
    const p = document.createElement("p");
    p.className = "hint";
    p.textContent = EMPTY_STATS_TEXT;
    box.appendChild(p);
    return;
  }
  const table = document.createElement("table");
  const head = table.createTHead().insertRow();
  for (const h of ["類別", "次數"]) {
    const th = document.createElement("th");
    th.scope = "col";
    th.textContent = h;
    head.appendChild(th);
  }
  const body = table.createTBody();
  for (const r of rows) {
    const tr = body.insertRow();
    tr.insertCell().textContent = r.label;
    tr.insertCell().textContent = String(r.count);
  }
  box.appendChild(table);
}

async function load(): Promise<Settings> {
  const s = await chrome.storage.local.get("settings");
  return { ...DEFAULT_SETTINGS, ...(s.settings ?? {}) };
}

function parseRules(text: string): { rules: CustomRule[]; bad: string[] } {
  const rules: CustomRule[] = [];
  const bad: string[] = [];
  for (const line of text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)) {
    const i = line.indexOf("=");
    const r = { name: line.slice(0, i).trim(), pattern: line.slice(i + 1).trim() };
    const problem = i < 1 ? "格式應為 名稱=規則" : customRuleProblem(r);
    if (problem) bad.push(`${line}（${problem}）`);
    else rules.push(r);
  }
  return { rules, bad };
}

async function renderGuardian(): Promise<void> {
  const box = $("ext-guardian");
  box.replaceChildren();
  if (!(await chrome.permissions.contains({ permissions: ["management"] }))) {
    const p = document.createElement("p");
    p.className = "hint";
    p.textContent = "尚未授權「管理擴充功能」權限。";
    box.appendChild(p);
    return;
  }
  const all = (await chrome.management.getAll()).filter((e) => e.id !== chrome.runtime.id && e.type === "extension");
  const cur: ExtInfo[] = all.map((e) => ({
    id: e.id,
    name: e.name,
    version: e.version,
    enabled: e.enabled,
    installType: e.installType,
    permissions: e.permissions ?? [],
    hostPermissions: e.hostPermissions ?? [],
  }));
  const prev = ((await chrome.storage.local.get("extSnapshot")).extSnapshot ?? []) as ExtInfo[];
  const changes = prev.length ? diff(prev, cur) : [];
  await chrome.storage.local.set({ extSnapshot: cur });
  const note = document.createElement("p");
  note.className = "hint";
  note.textContent = "權限多不代表是惡意程式；本工具也看不到其他擴充功能實際做了什麼，只能說明它「被允許」做什麼。";
  box.appendChild(note);
  if (changes.length) {
    const p = document.createElement("p");
    p.textContent = "自上次檢查以來的變更：" + changes.join("；");
    box.appendChild(p);
  }
  const table = document.createElement("table");
  const head = table.insertRow();
  for (const h of ["擴充功能", "權限範圍", "說明"]) {
    const th = document.createElement("th");
    th.textContent = h;
    head.appendChild(th);
  }
  for (const a of cur.map(assess).sort((x, y) => y.score - x.score)) {
    const tr = table.insertRow();
    for (const v of [a.ext.name, "●".repeat(a.score) + "○".repeat(3 - a.score), a.reasons.join("；") || "—"]) {
      tr.insertCell().textContent = v;
    }
  }
  box.appendChild(table);
}

async function init(): Promise<void> {
  const s = await load();
  for (const site of AI_SITES) {
    const li = document.createElement("li");
    li.textContent = site;
    $("ai-sites").appendChild(li);
  }
  document.querySelectorAll<HTMLInputElement>("input[data-module]").forEach((cb) => {
    cb.checked = s.modules[cb.dataset.module as ModuleKey];
  });
  $<HTMLInputElement>("apiBase").value = s.apiBase;
  $<HTMLInputElement>("dashboardBase").value = s.dashboardBase;
  $<HTMLInputElement>("deviceToken").value = s.deviceToken;
  $<HTMLInputElement>("autoReport").checked = s.autoReport;
  $<HTMLTextAreaElement>("customRules").value = s.customRules.map((r) => `${r.name}=${r.pattern}`).join("\n");
  renderStats((await chrome.storage.local.get("privacyStats")).privacyStats);
  await renderGuardian();

  $("pair").addEventListener("click", async () => {
    const apiBase = $<HTMLInputElement>("apiBase").value.trim().replace(/\/+$/, "");
    const code = $<HTMLInputElement>("pairCode").value.trim();
    const msg = $("pair-msg");
    if (!apiBase) {
      msg.textContent = "請先填寫 API 網址";
      return;
    }
    const bad = apiBaseProblem(apiBase); // SF-3: the pairing code and returned token must not travel over plain http
    if (bad) {
      msg.textContent = `API 網址不安全，未連線：${bad}`;
      return;
    }
    msg.textContent = "連線中…";
    try {
      const r = await fetch(apiUrl(apiBase, "/api/browser/pair"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code }),
        credentials: "omit",
        redirect: "error",
      });
      const body = await r.json().catch(() => ({}));
      if (!r.ok) {
        msg.textContent = typeof body.detail === "string" ? body.detail : `連線失敗（${r.status}）`;
        return;
      }
      $<HTMLInputElement>("deviceToken").value = body.token;
      $<HTMLInputElement>("pairCode").value = "";
      const current = await load();
      await chrome.storage.local.set({ settings: { ...current, apiBase, deviceToken: body.token } });
      await chrome.runtime.sendMessage({ type: "settings-changed" });
      msg.textContent = `已連線到「${body.company}」（${body.device_name}），權杖到期日 ${String(body.expires_at).slice(0, 10)}`;
    } catch {
      msg.textContent = "無法連線到 API，請確認網址與伺服器是否啟動";
    }
  });

  $<HTMLInputElement>("intelBlock").checked = s.intelBlock;
  $("intel-sync").addEventListener("click", async () => {
    $("intel-msg").textContent = "同步中…";
    const r = await chrome.runtime.sendMessage({ type: "intel-sync" });
    $("intel-msg").textContent = r.message ?? r.error ?? "";
  });

  $("save").addEventListener("click", async () => {
    // Permission requests must happen inside this click handler (user gesture).
    const apiBase = $<HTMLInputElement>("apiBase").value.trim();
    const badApi = apiBase ? apiBaseProblem(apiBase) : null;
    if (badApi) {
      $("saved").textContent = `未儲存：API 網址不安全（${badApi}）`; // SF-3: never persist an unsafe API URL
      return;
    }
    const modules = { ...s.modules };
    document.querySelectorAll<HTMLInputElement>("input[data-module]").forEach((cb) => {
      modules[cb.dataset.module as ModuleKey] = cb.checked;
    });
    const origins: string[] = [];
    const perms: chrome.runtime.ManifestPermission[] = [];
    if (modules.privacy_shield && !s.modules.privacy_shield) {
      // Prominent disclosure + affirmative consent inside the UI, before any permission request (CWS policy).
      const ok = confirm(
        "AI Privacy Shield 會在你授權的 AI 網站上讀取你在輸入框中輸入的文字，" +
          "以便在本機偵測金鑰、身分證字號、手機與信用卡號等敏感資料並提醒你遮罩。\n\n" +
          "這些文字不會傳送給 CyberShield 或任何第三方；若你另外開啟自動回報，只會送出類別與次數。\n\n" +
          "是否同意並啟用？",
      );
      if (!ok) modules.privacy_shield = false;
    }
    if (modules.privacy_shield) origins.push(...AI_SITES);
    if (modules.extension_guardian) perms.push("management");
    let intelBlock = $<HTMLInputElement>("intelBlock").checked;
    if (intelBlock && !s.intelBlock) {
      // declarativeNetRequest is a required API permission (Chrome forbids it as optional), but holding it is not
      // consent: blocking stays off until the user explicitly agrees here, and no rule exists before that.
      const ok = confirm(
        "啟用後，瀏覽器會直接擋下 165「遭停止解析涉詐網站」清單上的網站（顯示「已封鎖」頁面）。\n\n" +
          "比對完全在瀏覽器內完成，CyberShield 看不到你造訪了哪些網站，也不會傳送瀏覽紀錄。\n" +
          "隨時可以在這裡關閉，關閉後封鎖規則會立即移除。是否啟用？",
      );
      if (!ok) intelBlock = false;
    }
    $("saved").textContent = "";
    if (origins.length || perms.length) {
      const ok = await chrome.permissions.request({ origins, permissions: perms });
      if (!ok) {
        $("saved").textContent = "未取得所需權限，相關模組維持關閉。";
        modules.privacy_shield = false;
        modules.extension_guardian = false;
      }
    }
    if (!modules.extension_guardian && (await chrome.permissions.contains({ permissions: ["management"] }))) {
      await chrome.permissions.remove({ permissions: ["management"] });
    }
    const { rules, bad } = parseRules($<HTMLTextAreaElement>("customRules").value);
    $("rules-msg").textContent = bad.length ? `以下規則未採用：${bad.join("；")}` : "";
    const next: Settings = {
      modules,
      apiBase,
      dashboardBase: $<HTMLInputElement>("dashboardBase").value.trim(),
      deviceToken: $<HTMLInputElement>("deviceToken").value.trim(),
      autoReport: $<HTMLInputElement>("autoReport").checked,
      customRules: rules,
      intelBlock,
    };
    await chrome.storage.local.set({ settings: next });
    s.intelBlock = intelBlock;
    s.modules = modules;
    const r = await chrome.runtime.sendMessage({ type: "settings-changed" });
    // Show the ACTUAL blocking state (rules installed), not just the saved checkbox.
    if (r?.blocking) $("intel-msg").textContent = r.blocking.message;
    if (!$("saved").textContent) $("saved").textContent = r?.blocking?.error ? "已儲存，但封鎖規則建立失敗" : "已儲存";
    await renderGuardian();
  });
}

void init();
