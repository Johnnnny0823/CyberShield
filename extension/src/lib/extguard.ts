// Extension Guardian (ADR-029): explain the permissions of installed extensions. A powerful permission is NOT
// evidence of malice, and we cannot see what another extension actually does at runtime — the UI says so.
export interface ExtInfo {
  id: string;
  name: string;
  version: string;
  enabled: boolean;
  installType: string;
  permissions: string[];
  hostPermissions: string[];
}

const EXPLAIN: Record<string, [number, string]> = {
  "<all_urls>": [3, "可讀取並修改你造訪的所有網站內容"],
  debugger: [3, "可附加除錯器，完整控制分頁"],
  nativeMessaging: [3, "可與電腦上的其他程式溝通"],
  proxy: [3, "可變更瀏覽器的網路代理設定"],
  webRequest: [2, "可觀察網路請求"],
  webRequestBlocking: [3, "可攔截並修改網路請求"],
  declarativeNetRequestWithHostAccess: [2, "可依規則修改特定網站的請求"],
  cookies: [2, "可讀取 cookie（含登入狀態）"],
  history: [2, "可讀取瀏覽紀錄"],
  tabs: [1, "可看到分頁網址與標題"],
  management: [2, "可管理其他擴充功能"],
  clipboardRead: [2, "可讀取剪貼簿"],
  downloads: [1, "可管理下載"],
  scripting: [1, "可在已授權的網站執行腳本"],
};

export interface Assessment {
  ext: ExtInfo;
  score: number; // 0..3 ordinal, not a probability
  reasons: string[];
}

export function assess(ext: ExtInfo): Assessment {
  const reasons: string[] = [];
  let score = 0;
  const allHosts = ext.hostPermissions.some((h) => ["<all_urls>", "*://*/*", "http://*/*", "https://*/*"].includes(h));
  if (allHosts) {
    score = 3;
    reasons.push(EXPLAIN["<all_urls>"][1]);
  } else if (ext.hostPermissions.length > 0) {
    score = Math.max(score, 1);
    reasons.push(`可存取 ${ext.hostPermissions.length} 個指定網站`);
  }
  for (const p of ext.permissions) {
    const e = EXPLAIN[p];
    if (e) {
      score = Math.max(score, e[0]);
      reasons.push(e[1]);
    }
  }
  if (ext.installType === "development") reasons.push("以開發者模式載入（非商店安裝）");
  if (ext.installType === "sideload") {
    score = Math.max(score, 2);
    reasons.push("由其他程式側載安裝");
  }
  return { ext, score, reasons };
}

/** Compare with the last snapshot to surface version / permission changes. */
export function diff(prev: ExtInfo[], cur: ExtInfo[]): string[] {
  const byId = new Map(prev.map((e) => [e.id, e]));
  const out: string[] = [];
  for (const e of cur) {
    const p = byId.get(e.id);
    if (!p) {
      out.push(`新安裝：${e.name}`);
      continue;
    }
    const before = [...p.permissions, ...p.hostPermissions];
    const added = [...e.permissions, ...e.hostPermissions].filter((x) => !before.includes(x));
    if (added.length) out.push(`${e.name} 新增權限：${added.join("、")}`);
    if (p.version !== e.version) out.push(`${e.name} 版本 ${p.version} → ${e.version}`);
  }
  return out;
}
