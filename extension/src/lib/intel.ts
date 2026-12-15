// 165 fraud-domain intel in the extension (ADR-040).
// Three separate capabilities, each with its own permission story:
//   1. on-demand match (default): ScamLens checks the current page's domain against the local copy — no new permission;
//   2. opt-in blocking: declarativeNetRequest dynamic "block" rules — matching happens inside the browser, the
//      extension never sees which sites were visited (no feedback permission);
//   3. DOM deep analysis stays user-triggered (activeTab), unchanged.
// The bundle is public government open data downloaded from the company's own CyberShield server.

export interface IntelBundle {
  feed: string;
  title: string;
  source_url: string;
  license: string;
  retrieved_at: string; // when the SERVER imported the feed
  latest_period: string;
  max_age_days: number;
  count: number;
  sha256: string;
  domains: string[];
}

export interface IntelMeta {
  title: string;
  source_url: string;
  license: string;
  retrieved_at: string;
  latest_period: string;
  max_age_days: number;
  count: number;
  sha256: string;
  etag: string;
  synced_at: string; // when THIS extension last confirmed it has the current bundle
  rules: number;
  skipped_non_ascii: number;
}

export const RULE_ID_BASE = 100_000;
export const DOMAINS_PER_RULE = 1000;
export const MAX_DYNAMIC_RULES = 30_000; // Chrome 121+ limit for "safe" (block) dynamic rules

const ASCII_DOMAIN = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

async function sha256Hex(text: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Detects truncated or corrupted downloads. Not a signature: authenticity relies on TLS to the company server. */
export async function verifyBundle(b: IntelBundle): Promise<string | null> {
  if (!b || !Array.isArray(b.domains)) return "格式錯誤";
  if (b.domains.length !== b.count) return "網域數量與標示不符";
  if ((await sha256Hex(b.domains.join("\n"))) !== b.sha256) return "完整性檢查失敗（雜湊不符）";
  return null;
}

/** Block rules for top-level pages and frames. requestDomains also matches sub-domains (Chrome DNR semantics). */
export function buildBlockRules(domains: string[]): { rules: chrome.declarativeNetRequest.Rule[]; skipped: number } {
  const ok = domains.filter((d) => ASCII_DOMAIN.test(d));
  const rules: chrome.declarativeNetRequest.Rule[] = [];
  for (let i = 0; i < ok.length; i += DOMAINS_PER_RULE) {
    rules.push({
      id: RULE_ID_BASE + rules.length,
      priority: 1,
      action: { type: "block" as chrome.declarativeNetRequest.RuleActionType },
      condition: {
        requestDomains: ok.slice(i, i + DOMAINS_PER_RULE),
        resourceTypes: ["main_frame", "sub_frame"] as chrome.declarativeNetRequest.ResourceType[],
      },
    });
  }
  if (rules.length > MAX_DYNAMIC_RULES) throw new Error("too many rules");
  return { rules, skipped: domains.length - ok.length };
}

export function isStale(meta: Pick<IntelMeta, "retrieved_at" | "max_age_days">, now = Date.now()): boolean {
  return now - Date.parse(meta.retrieved_at) > meta.max_age_days * 86_400_000;
}

/** Host or any parent domain listed (same semantics as requestDomains). */
export function matchHost(set: Set<string>, host: string): string | null {
  const parts = host
    .toLowerCase()
    .replace(/^www\./, "")
    .split(".");
  for (let i = 0; i < parts.length - 1; i++) {
    const d = parts.slice(i).join(".");
    if (set.has(d)) return d;
  }
  return null;
}

/**
 * `blocking` is the user's setting; `activeRules` is how many CyberShield DNR rules are ACTUALLY installed (popup reads
 * chrome.declarativeNetRequest.getDynamicRules()). The text never claims more than what is really in effect.
 */
export function describe(
  meta: IntelMeta | null,
  blocking: boolean,
  now = Date.now(),
  activeRules?: number,
): { level: "ok" | "warning" | "off"; message: string } {
  if (!blocking && activeRules) {
    return {
      level: "warning",
      message: `165 涉詐網域情資：自動封鎖已關閉，但仍有 ${activeRules} 條封鎖規則存在。請到設定頁按「儲存」重新套用`,
    };
  }
  if (!meta) {
    return {
      level: "off",
      message: `165 涉詐網域情資：尚未同步（需先用綁定碼連線 Dashboard）${blocking ? "；已勾選自動封鎖，但沒有清單可封鎖" : ""}`,
    };
  }
  if (blocking && activeRules === 0 && meta.count > 0) {
    return {
      level: "warning",
      message:
        "165 涉詐網域情資：已勾選自動封鎖，但目前沒有生效的封鎖規則（可能建立失敗）。請到設定頁按「立即同步情資」",
    };
  }
  const days = Math.floor((now - Date.parse(meta.synced_at)) / 86_400_000);
  const base = `165 涉詐網域情資：${meta.count.toLocaleString()} 個網域，資料至民國 ${meta.latest_period}，${days} 天前同步`;
  const mode = blocking ? "已啟用自動封鎖" : "只在你按「分析此頁」時比對";
  if (isStale(meta, now)) return { level: "warning", message: `${base}。情資已過期，可能漏掉新的詐騙網站（${mode}）` };
  return { level: "ok", message: `${base}。${mode}` };
}
