// Port of analyze_message() keyword rules (backend/app/analyzers/message_url.py). Keywords come from the shared
// fixtures/rules/message_rules.json, so both sides always use identical lists.
import { analyzeUrl, parseUrl, type ParsedURL } from "./url";
import { BRANDS, KW, finding, type Finding } from "./rules";

const URL_RE = /\b((?:h(?:tt|xx)ps?|ftp)\[?:\]?\/\/[^\s<>"'（）「」，。]+|www\.[^\s<>"'（）「」，。]+)/gi;

function containsAny(text: string, words: string[]): string[] {
  const low = text.toLowerCase();
  return words.filter((w) => low.includes(w.toLowerCase()));
}

const CRED = KW.credential_rule;
const SENTENCE_BREAK = new RegExp(CRED.sentence_breaks);

function spans(sentence: string, words: string[]): [number, number, string][] {
  const low = sentence.toLowerCase();
  const out: [number, number, string][] = [];
  for (const w of words) {
    let i = low.indexOf(w.toLowerCase());
    while (i >= 0) {
      out.push([i, i + w.length, w]);
      i = low.indexOf(w.toLowerCase(), i + 1);
    }
  }
  return out;
}

/** ADR-036 port of backend credential_request(): verb + object in one sentence, close, not overlapping, not negated. */
export function credentialRequest(text: string): string[] {
  const hits: string[] = [];
  for (const sentence of text.split(SENTENCE_BREAK)) {
    const objs = spans(sentence, KW.credential_objects);
    const verbs = spans(sentence, KW.credential_verbs).filter((v) => !objs.some((o) => o[0] <= v[0] && v[1] <= o[1]));
    for (const [vs, ve, vw] of verbs) {
      for (const [os, oe, ow] of objs) {
        if (vs < oe && os < ve) continue;
        const gap = os >= ve ? os - ve : vs - oe;
        if (gap > CRED.max_gap) continue;
        const first = Math.min(vs, os);
        const before = sentence.slice(Math.max(0, first - CRED.lookback), first).toLowerCase();
        if (CRED.negation_cues.some((c) => before.includes(c.toLowerCase()))) continue;
        hits.push(ow, vw);
      }
    }
  }
  return [...new Set(hits)];
}

const CONTACT_HANDLE = new RegExp(KW.contact_handle_pattern, "g");

/** Messaging-app handles ("@ab12cd34") with a contact word just before them — same logic as the backend. */
export function contactHandles(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(CONTACT_HANDLE)) {
    const before = text.slice(Math.max(0, (m.index ?? 0) - 20), m.index).toLowerCase();
    if (KW.contact_context.some((c) => before.includes(c.toLowerCase()))) out.push(m[0]);
  }
  return out;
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
  const cred = credentialRequest(text);
  if (cred.length) hit("MSG-CREDENTIAL-REQUEST", cred);
  if ((w = containsAny(text, KW.payment)).length) hit("MSG-PAYMENT-PRESSURE", w);
  if ((w = containsAny(text, KW.invest)).length) hit("MSG-INVEST-SCAM", w);
  // MSG-ATTACHMENT-LURE is a backend-only (email) rule: on a web page, file links are normal.
  const lineAdd = containsAny(text, KW.line_add);
  if (lineAdd.length) hit("MSG-LINE-ADD-FRIEND", lineAdd);
  // ADR-035: fake duplicate order / auto-renewal + private "customer service" contact or payment instructions.
  const handles = contactHandles(text);
  if (handles.length) hit("MSG-OFFPLATFORM-CONTACT", handles);
  const pretext = containsAny(text, KW.billing_pretext);
  if (pretext.length) hit("MSG-BILLING-PRETEXT", pretext);
  const lure = handles.length ? handles : lineAdd.length ? lineAdd : containsAny(text, KW.payment);
  if (pretext.length && lure.length) hit("MSG-REFUND-SCAM-PATTERN", [...pretext, ...lure]);
  const low = text.toLowerCase();
  for (const brand of BRANDS) {
    const kw = brand.keywords.find((k) => low.includes(k.toLowerCase()));
    if (!kw || !parsed.length) continue;
    const foreign = parsed.filter((p) => !brand.domains.includes(p.registered));
    if (foreign.length === parsed.length) {
      out.push(
        finding(
          "MSG-BRAND-MISMATCH",
          `claimed=${brand.name}`,
          [...new Set(foreign.map((p) => p.registered))].join(", "),
        ),
      );
    }
  }
  return out;
}
