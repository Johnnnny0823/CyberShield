// ScamLens page analysis = URL rules + message rules on visible text + page-structure rules (PAGE-*).
// Input is a small snapshot collected in the tab; nothing leaves the browser unless the user reports it.
import { analyzeMessage } from "./text";
import { analyzeUrl, parseUrl } from "./url";
import { BRANDS, PAGE_KEYWORDS, finding, type Finding } from "./rules";
import { detectInjection } from "./agent";

export interface PageSnapshot {
  url: string;
  title: string;
  text: string; // visible text, truncated by the collector
  hiddenText: string; // text present in the DOM but not visible (for Web Agent Shield)
  passwordFields: number;
  forms: { action: string; hasPassword: boolean }[];
}

const LOCAL = /^(localhost|127\.0\.0\.1|\[::1\])$/;

function anyOf(text: string, words: string[]): string[] {
  const low = text.toLowerCase();
  return words.filter((w) => low.includes(w.toLowerCase()));
}

export function analyzePage(s: PageSnapshot, opts: { webAgentShield?: boolean } = {}): Finding[] {
  const out: Finding[] = [...analyzeUrl(s.url)];
  const body = `${s.title}\n${s.text}`.slice(0, 20000);
  out.push(
    ...analyzeMessage(body).filter((f) => !f.rule_id.startsWith("URL-") || !out.some((o) => o.rule_id === f.rule_id)),
  );
  let page;
  try {
    page = parseUrl(s.url);
  } catch {
    return dedupe(out);
  }
  if (s.passwordFields > 0 && page.scheme === "http" && !LOCAL.test(page.asciiHost))
    out.push(finding("PAGE-PASSWORD-NO-TLS"));
  // Local dev pages are still analysed for the other rules; only the TLS rule skips localhost.
  for (const f of s.forms) {
    if (!f.hasPassword || !f.action) continue;
    try {
      const target = parseUrl(new URL(f.action, s.url).href);
      if (target.registered !== page.registered) {
        out.push(finding("PAGE-FORM-CROSS-DOMAIN", `form→${target.registered}`, target.registered));
      }
    } catch {
      /* ignore malformed action */
    }
  }
  if (s.passwordFields > 0) {
    for (const b of BRANDS) {
      const kw = b.keywords.find(
        (k) => (k.length >= 4 || !/^[\x00-\x7f]+$/.test(k)) && body.toLowerCase().includes(k.toLowerCase()),
      );
      if (kw && !b.domains.includes(page.registered)) {
        out.push(finding("PAGE-BRAND-LOGIN", `brand=${b.name}`, page.registered));
        break;
      }
    }
  }
  const groups: [string, { triggers: string[]; asks: string[] }][] = [
    ["PAGE-FAKE-VOTE", PAGE_KEYWORDS.fake_vote],
    ["PAGE-FAKE-SHOP", PAGE_KEYWORDS.fake_shop],
    ["PAGE-FAKE-SUPPORT", PAGE_KEYWORDS.fake_support],
  ];
  for (const [rule, g] of groups) {
    const t = anyOf(body, g.triggers);
    const a = anyOf(body, g.asks);
    if (t.length && a.length) out.push(finding(rule, `命中：${[...t, ...a].slice(0, 6).join("、")}`));
  }
  if (opts.webAgentShield) out.push(...detectInjection(s.text, s.hiddenText));
  return dedupe(out);
}

function dedupe(fs: Finding[]): Finding[] {
  const seen = new Set<string>();
  return fs.filter((f) => (seen.has(f.rule_id) ? false : (seen.add(f.rule_id), true)));
}

export const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 } as const;
export function overall(fs: Finding[]): "high" | "medium" | "low" | "none" {
  const m = Math.max(-1, ...fs.map((f) => SEV_RANK[f.severity]));
  return m >= 3 ? "high" : m === 2 ? "medium" : m >= 0 ? "low" : "none";
}
