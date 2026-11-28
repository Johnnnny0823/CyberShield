// Shared rule data (single source with the backend, ADR-024). Bundled at build time; nothing is fetched at runtime.
import brands from "../../../fixtures/intel/brands.json";
import blocklist from "../../../fixtures/intel/blocklist.json";
import messageRules from "../../../fixtures/rules/message_rules.json";
import psl from "../../../fixtures/rules/public_suffix.json";
import browserRules from "../../../fixtures/rules/browser_rules.json";

export interface Brand {
  name: string;
  keywords: string[];
  domains: string[];
}
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export interface RuleSpec {
  module: "scamlens" | "privacy_shield" | "web_agent_shield";
  severity: Severity;
  title: string;
  recommendation: string;
}

export const BRANDS: Brand[] = brands.brands;
export const OFFICIAL_DOMAINS = new Set(BRANDS.flatMap((b) => b.domains));
export const BLOCKED_DOMAINS = new Map(blocklist.domains.map((d) => [d.value.toLowerCase(), d]));
export const BLOCKED_PACKAGES = blocklist.packages;
export const SHORTENERS = new Set(blocklist.shorteners);
export const HEURISTIC_TLDS = new Set(blocklist.heuristic_tlds);
export const INTEL_VERSION = blocklist._meta.version;
export const KW = messageRules;
export const SUFFIXES = new Set(psl.suffixes);
export const PAGE_KEYWORDS = browserRules.page_keywords;
export const RULES = browserRules.rules as Record<string, RuleSpec>;

export interface Finding {
  rule_id: string;
  severity: Severity;
  title: string;
  detail: string;
  evidence: string; // short, human-readable; never a secret value
}

export function finding(rule_id: string, detail = "", evidence = ""): Finding {
  const spec = RULES[rule_id];
  if (!spec) throw new Error(`unknown rule ${rule_id}`);
  return { rule_id, severity: spec.severity, title: spec.title, detail, evidence };
}
