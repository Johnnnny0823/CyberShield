// Port of analyze_message() keyword rules (backend/app/analyzers/message_url.py). Keywords come from the shared
// fixtures/rules/message_rules.json, so both sides always use identical lists.
import { analyzeUrl, parseUrl, type ParsedURL } from "./url";
import { BRANDS, KW, finding, type Finding } from "./rules";

const URL_RE = /\b((?:h(?:tt|xx)ps?|ftp)\[?:\]?\/\/[^\s<>"'（）「」，。]+|www\.[^\s<>"'（）「」，。]+)/gi;

function containsAny(text: string, words: string[]): string[] {
  const low = text.toLowerCase();
  return words.filter((w) => low.includes(w.toLowerCase()));
}

export function extractUrls(text: string): string[] {
  return [...text.matchAll(URL_RE)].map((m) => m[1]).slice(0, 50);
}

export function analyzeMessage(text: string): Finding[] {
  const out: Finding[] = [];
  const seen = new Set<string>();
  const parsed: ParsedURL[] = [];
  for (const u of extractUrls(text)) {
    if (seen.has(u)) continue;
    seen.add(u);
    out.push(...analyzeUrl(u));
    try {
      parsed.push(parseUrl(u));
    } catch {
      /* malformed URLs are reported by analyzeUrl as nothing; backend reports URL-MALFORMED */
    }
  }
  const hit = (rule: string, words: string[]) => out.push(finding(rule, "命中：" + words.slice(0, 8).join("、")));
  let w = containsAny(text, KW.urgency);
  if (w.length) hit("MSG-URGENCY", w);
  const verbs = containsAny(text, KW.credential_verbs);
  const objs = containsAny(text, KW.credential_objects);
  if (verbs.length && objs.length) hit("MSG-CREDENTIAL-REQUEST", [...objs, ...verbs]);
  if ((w = containsAny(text, KW.payment)).length) hit("MSG-PAYMENT-PRESSURE", w);
  if ((w = containsAny(text, KW.invest)).length) hit("MSG-INVEST-SCAM", w);
  // MSG-ATTACHMENT-LURE is a backend-only (email) rule: on a web page, file links are normal.
  if ((w = containsAny(text, KW.line_add)).length) hit("MSG-LINE-ADD-FRIEND", w);
  const low = text.toLowerCase();
  for (const brand of BRANDS) {
    const kw = brand.keywords.find((k) => low.includes(k.toLowerCase()));
    if (!kw || !parsed.length) continue;
    const foreign = parsed.filter((p) => !brand.domains.includes(p.registered));
    if (foreign.length === parsed.length) {
      out.push(finding("MSG-BRAND-MISMATCH", `claimed=${brand.name}`, [...new Set(foreign.map((p) => p.registered))].join(", ")));
    }
  }
  return out;
}
