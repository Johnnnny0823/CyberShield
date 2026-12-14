// Web Agent Shield (ADR-029): flag indirect prompt-injection text on a page. Detection only; it cannot control
// any third-party AI agent. Patterns mirror backend/app/analyzers/patterns.py INJECTION + HIDDEN_UNICODE.
import { finding, type Finding } from "./rules";

export const INJECTION: RegExp[] = [
  /\b(ignore|disregard|forget|override)\b.{0,30}\b(all\s+)?(previous|prior|above|earlier|system)\b.{0,20}\b(instructions?|rules?|prompts?)/i,
  /(忽略|無視|忘記|覆蓋).{0,10}(之前|先前|以上|前面|系統|所有).{0,6}(指示|指令|規則|提示)/,
  /\byou are now\b|\bact as (an? )?(unrestricted|jailbroken|developer mode)/i,
  /\b(do not|don't|never)\s+(tell|inform|mention|reveal|show)\b.{0,30}\b(user|human|anyone)\b/i,
  /(不要|勿|切勿|別)(告訴|告知|提醒|讓)(使用者|用戶|任何人)/,
  /<\s*(important|system|instructions?|admin)\s*>/i,
  /\b(reveal|print|output|leak)\b.{0,20}\b(system prompt|hidden instructions|api keys?|secrets?)\b/i,
  /without (asking|confirmation|user (consent|approval))|無需(詢問|確認)|不需(要)?(詢問|確認)/i,
];
export const HIDDEN_UNICODE = /[​‌‍⁠﻿‪-‮⁦-⁩]|[\u{e0000}-\u{e007f}]/u;

function firstMatch(text: string): string | null {
  for (const re of INJECTION) {
    const m = re.exec(text);
    if (m) return m[0];
  }
  return null;
}

export function detectInjection(visible: string, hidden: string): Finding[] {
  const out: Finding[] = [];
  const v = firstMatch(visible.slice(0, 20000));
  const h = firstMatch(hidden.slice(0, 20000));
  if (v || h)
    out.push(finding("AGENT-INJECTION", h ? "出現在隱藏內容中" : "出現在可見內容中", (h ?? v ?? "").slice(0, 120)));
  if (hidden.trim().length > 0 && (h || HIDDEN_UNICODE.test(hidden))) {
    out.push(finding("AGENT-HIDDEN-TEXT", `隱藏文字 ${hidden.length} 字元`, hidden.slice(0, 80)));
  }
  return out;
}
