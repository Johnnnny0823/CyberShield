// AI Privacy Shield detector (local only). Returns spans + per-type counts; masking replaces each span.
// Secret patterns mirror backend/app/security.py; PII rules are Taiwan-oriented with checksum validation.

export type Category = "secret" | "pii" | "custom";
export interface Span {
  type: string;
  category: Category;
  start: number;
  end: number;
}

const SECRET_PATTERNS: [string, RegExp][] = [
  ["private_key", /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g],
  ["aws_access_key", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ["github_token", /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b/g],
  ["slack_token", /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g],
  ["google_api_key", /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ["api_key", /\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g],
  ["jwt", /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g],
  ["bearer_token", /\bbearer\s+[A-Za-z0-9._~+/-]{12,}=*/gi],
  ["url_credentials", /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/gi],
  [
    "password_assignment",
    /\b[A-Za-z0-9_-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|client[_-]?secret)[A-Za-z0-9_-]*"?\s*[:=]\s*"?[^\s"',}]{4,}/gi,
  ],
];

const TW_ID_LETTERS = "ABCDEFGHJKLMNPQRSTUVXYWZIO"; // A=10 ... O=35 (Ministry of the Interior ordering)

export function validTaiwanId(id: string): boolean {
  if (!/^[A-Z][1289]\d{8}$/.test(id)) return false;
  const code = TW_ID_LETTERS.indexOf(id[0]) + 10;
  let sum = Math.floor(code / 10) + (code % 10) * 9;
  for (let i = 1; i <= 8; i++) sum += Number(id[i]) * (9 - i);
  sum += Number(id[9]);
  return sum % 10 === 0;
}

export function luhn(digits: string): boolean {
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return digits.length >= 13 && sum % 10 === 0;
}

const PII: [string, RegExp, ((m: string) => boolean)?][] = [
  ["email", /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g],
  ["tw_national_id", /\b[A-Z][1289]\d{8}\b/g, validTaiwanId],
  ["tw_mobile", /(?<!\d)09\d{2}[- ]?\d{3}[- ]?\d{3}(?!\d)/g],
  ["credit_card", /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g, (m) => luhn(m.replace(/\D/g, ""))],
];

export interface CustomRule {
  name: string;
  pattern: string;
}

// ---- K9: user-supplied regular expressions (ReDoS). Static screening + measured probe + runtime budget.
const UNBOUNDED = /(?<!\\)(?:[*+]|\{\d+,\})/g;

/** Returns a zh-TW reason if the pattern is considered unsafe, otherwise null. Conservative on purpose:
 *  enterprise rules (employee IDs, project codes) never need these constructs. */
export function regexRisk(pattern: string): string | null {
  if (/\\[1-9]|\\k</.test(pattern)) return "不支援反向參照（\\1、\\k<…>）";
  if (/\(\?<?[=!]/.test(pattern)) return "不支援前後查找（lookahead／lookbehind）";
  // a quantified group that itself contains an unbounded quantifier or an alternation: (a+)+, (a|aa)*, (\d+){3}
  const groupQuantified = /\((?:[^()\\]|\\.)*\)(?:[*+?]|\{\d+(?:,\d*)?\})/g;
  for (const m of pattern.matchAll(groupQuantified)) {
    const inner = m[0].slice(0, m[0].lastIndexOf(")"));
    if (/(?<!\\)[*+]|\{\d+,\}/.test(inner) || /(?<!\\)\|/.test(inner)) return "不支援巢狀重複，例如 (a+)+ 或 (a|b)*";
  }
  if ((pattern.match(UNBOUNDED) ?? []).length > 2) return "最多只能有 2 個不限次數的重複（* 或 +）";
  for (const m of pattern.matchAll(/\{(\d+)(?:,(\d+))?\}/g))
    if (Number(m[2] ?? m[1]) > 100) return "重複次數上限為 100";
  return null;
}

const PROBES = ["a", "1", " ", "aA1-_.@", "あ"];

/** Worst observed time (ms) on adversarial inputs of growing length; stops early when a run is already slow. */
export function probeRegex(re: RegExp, limitMs = 10): number {
  let worst = 0;
  for (const n of [50, 100, 200, 400]) {
    for (const p of PROBES) {
      const input = p.repeat(Math.ceil(n / p.length)).slice(0, n) + "!";
      const t0 = performance.now();
      re.lastIndex = 0;
      for (const _ of input.matchAll(re)) {
        /* consume */
      }
      worst = Math.max(worst, performance.now() - t0);
      if (worst > limitMs) return worst;
    }
  }
  return worst;
}

export function customRuleProblem(r: CustomRule): string | null {
  if (!/^[a-z0-9_]{1,40}$/.test(r.name)) return "名稱只能用小寫英文、數字、底線（最多 40 字）";
  if (!r.pattern || r.pattern.length > 200) return "規則長度需在 1–200 字之間";
  const risk = regexRisk(r.pattern);
  if (risk) return risk;
  let re: RegExp;
  try {
    re = new RegExp(r.pattern, "g");
  } catch {
    return "不是有效的正規表示式";
  }
  if (re.test("")) return "規則會比對到空字串";
  if (probeRegex(re) > 10) return "最壞情況執行時間過長，可能拖慢瀏覽器";
  return null;
}

export function compileCustom(rules: CustomRule[]): [string, RegExp][] {
  const out: [string, RegExp][] = [];
  for (const r of rules.slice(0, 50)) {
    if (customRuleProblem(r)) continue; // unsafe or invalid rules are skipped (and shown with the reason in options)
    out.push([r.name, new RegExp(r.pattern, "g")]);
  }
  return out;
}

export const MAX_SCAN = 20000;
/** Custom (user) rules only scan this much text, and a rule that ever takes longer than the budget is disabled. */
export const MAX_SCAN_CUSTOM = 5000;
export const CUSTOM_BUDGET_MS = 50;
const disabledCustom = new Set<string>();
export const disabledCustomRules = () => [...disabledCustom];

export function detectSensitive(
  text: string,
  custom: [string, RegExp][] = [],
): { spans: Span[]; counts: Record<string, number> } {
  const t = text.slice(0, MAX_SCAN);
  const spans: Span[] = [];
  const run = (type: string, category: Category, re: RegExp, ok?: (m: string) => boolean) => {
    re.lastIndex = 0;
    for (const m of t.matchAll(re)) {
      if (m.index === undefined || !m[0]) continue;
      if (ok && !ok(m[0])) continue;
      spans.push({ type, category, start: m.index, end: m.index + m[0].length });
    }
  };
  for (const [n, re] of SECRET_PATTERNS) run(n, "secret", re);
  for (const [n, re, ok] of PII) run(n, "pii", re, ok);
  const tc = t.slice(0, MAX_SCAN_CUSTOM);
  for (const [n, re] of custom) {
    if (disabledCustom.has(n)) continue;
    const t0 = performance.now();
    re.lastIndex = 0;
    for (const m of tc.matchAll(re)) {
      if (m.index === undefined || !m[0]) continue;
      spans.push({ type: n, category: "custom", start: m.index, end: m.index + m[0].length });
    }
    if (performance.now() - t0 > CUSTOM_BUDGET_MS) disabledCustom.add(n);
  }
  // keep the earliest/longest span when patterns overlap
  spans.sort((a, b) => a.start - b.start || b.end - a.end);
  const kept: Span[] = [];
  for (const s of spans) if (!kept.length || s.start >= kept[kept.length - 1].end) kept.push(s);
  const counts: Record<string, number> = {};
  for (const s of kept) counts[s.type] = (counts[s.type] ?? 0) + 1;
  return { spans: kept, counts };
}

const LABEL: Record<string, string> = {
  email: "Email",
  tw_national_id: "身分證字號",
  tw_mobile: "手機號碼",
  credit_card: "信用卡號",
};

export function mask(text: string, spans: Span[]): string {
  let out = "";
  let last = 0;
  for (const s of spans) {
    out += text.slice(last, s.start) + `[已遮罩:${LABEL[s.type] ?? s.type}]`;
    last = s.end;
  }
  return out + text.slice(last);
}

export function ruleFor(spans: Span[]): string[] {
  const cats = new Set(spans.map((s) => s.category));
  return [
    ...(cats.has("secret") ? ["PRIV-SECRET"] : []),
    ...(cats.has("pii") ? ["PRIV-PII"] : []),
    ...(cats.has("custom") ? ["PRIV-CUSTOM"] : []),
  ];
}
